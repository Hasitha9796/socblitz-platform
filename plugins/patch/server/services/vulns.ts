/*
 * Read side of the Wazuh vulnerability detector: the manager keeps one
 * document per (agent, package, CVE) in wazuh-states-vulnerabilities-*
 * and this plugin only ever reads it (kibanaserver can read wazuh-*).
 * Everything here is aggregation-shaped so a fleet with hundreds of
 * thousands of findings still syncs in seconds.
 *
 * Accuracy layer (what commercial scanners call "running kernel only"):
 * the detector reports every installed kernel package. A host that has
 * linux-image-6.8.0-149 installed but still runs -139 gets both CVE sets,
 * and an old kernel kept for rollback doubles the count again. A Scope
 * describes, per host, the kernel packages that are installed but NOT
 * running; they are left out of every count (must_not) and shown apart.
 * Active exceptions are a second must_not used for SLA / overdue counts.
 */
import type { OpenSearchClient } from '../../../../src/core/server';
import { FindingException, normSeverity, Severity, SevCounts, VulnRow, zeroSev } from '../../common';

export interface HostVulnAgg {
  agent_id: string;
  agent_name: string;
  counts: SevCounts;
  overdue: SevCounts;            // findings older than the SLA for their severity (exceptions excluded)
  total: number;
  oldest?: string;
  /** package name -> number of findings (CVEs) against it on this host */
  packages: Map<string, number>;
  /** packages whose findings say a fixed version is published ("Package less than X") -> fixed version */
  fixPublished: Map<string, { count: number; fixed: string }>;
  excepted: number;
}

export interface CveAgg {
  id: string;
  severity: Severity;
  score?: number;
  cvss_version?: string;
  description?: string;
  reference?: string;
  published_at?: string;
  first_detected_at: string;
  under_evaluation?: boolean;
  hosts: Array<{ agent_id: string; agent_name: string; packages: string[]; detected_at?: string }>;
}

/** Per host: kernel packages installed but not running (left out of the counts). */
export interface KernelScope {
  agent_id: string;
  running: string;
  running_pkg?: string;          // package that carries the running kernel
  inactive: Array<{ name: string; version?: string; abi: string }>;
  newest?: { name: string; abi: string };   // newest installed kernel when newer than the running one
}

export interface Scope {
  kernels: Map<string, KernelScope>;
  exceptions: FindingException[];        // active ones only
}

export const emptyScope = (): Scope => ({ kernels: new Map(), exceptions: [] });

const src = (h: any) => h._source ?? {};

// ---- kernel package classification -------------------------------------

const DEB_KERNEL = /^linux-(?:image|modules|modules-extra|headers|tools|cloud-tools|buildinfo|objects|signatures|lib-rust|modules-ipu6|modules-iwlwifi|modules-nvidia[\w.-]*?)(?:-unsigned)?-(\d+\.\d+\.\d+-\d+)(?:-[a-z0-9.+]+)?$/;
const RPM_KERNEL = /^kernel(?:-uek|-rt|-default|-azure|-64k|-ml|-lt)?(?:-core|-modules(?:-core|-extra)?)?$/;

/** The kernel ABI a package carries, or undefined if it is not a kernel package. */
export function kernelAbi(name: string, version?: string): string | undefined {
  const d = DEB_KERNEL.exec(name);
  if (d) return d[1];
  if (RPM_KERNEL.test(name) && version) return version.replace(/^\d+:/, '');
  return undefined;
}

/** Strip arch / flavour so `uname -r` compares with package versions. */
export function runningCore(uname: string): string {
  return uname.trim().replace(/\.(x86_64|aarch64|i686|ppc64le|s390x|armv7hl)$/, '').replace(/-(default|azure|64k|rt|generic|lowlatency|aws|gcp|kvm|oracle|virtual|amd64|arm64|cloud-amd64)$/, '');
}

export function abiMatchesRunning(abi: string, uname: string): boolean {
  const deb = /^(\d+\.\d+\.\d+-\d+)/.exec(uname.trim());
  const r = runningCore(uname);
  if (abi === r || (deb && abi === deb[1])) return true;
  return abi.startsWith(`${r}.`) || r.startsWith(`${abi}.`) || abi.startsWith(`${r}_`);
}

export function cmpVersion(a: string, b: string): number {
  const pa = a.split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = b.split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? -1) - (pb[i] ?? -1);
    if (d) return d;
  }
  return 0;
}

/** "Package less than 0:6.8.0-147" -> "6.8.0-147" */
export function fixedVersionOf(condition?: string): string | undefined {
  const m = /^Package less than (.+)$/.exec(condition ?? '');
  return m ? m[1].replace(/^\d+:/, '').trim() : undefined;
}
export const isEsmVersion = (v?: string) => Boolean(v && /esm|~pro/i.test(v));

export class VulnReader {
  constructor(private readonly client: OpenSearchClient, public pattern: string) {}

  setPattern(p: string) { if (p && p.trim()) this.pattern = p.trim(); }

  private async search(body: any): Promise<any> {
    const r = await this.client.search({ index: this.pattern, body, ignore_unavailable: true, allow_no_indices: true } as any);
    return r.body as any;
  }

  /** Composite pagination helper. */
  private async composite(sources: any[], aggs: any, size = 500, query?: any): Promise<any[]> {
    const out: any[] = [];
    let after: any;
    for (;;) {
      const body = await this.search({ size: 0, ...(query ? { query } : {}), aggs: { c: { composite: { size, sources, ...(after ? { after } : {}) }, ...(aggs ? { aggs } : {}) } } });
      const buckets = body?.aggregations?.c?.buckets ?? [];
      out.push(...buckets);
      after = body?.aggregations?.c?.after_key;
      if (!after || buckets.length < size) break;
    }
    return out;
  }

  // ---- scope clauses -------------------------------------------------------

  /** One clause matching every finding on an inactive kernel (for must_not). */
  static kernelClauses(scope: Scope): any[] {
    const out: any[] = [];
    for (const k of scope.kernels.values()) {
      if (!k.inactive.length) continue;
      const deb = k.inactive.filter((p) => DEB_KERNEL.test(p.name)).map((p) => p.name);
      if (deb.length) out.push({ bool: { filter: [{ term: { 'agent.id': k.agent_id } }, { terms: { 'package.name': deb } }] } });
      for (const p of k.inactive.filter((x) => !DEB_KERNEL.test(x.name) && x.version)) {
        out.push({ bool: { filter: [{ term: { 'agent.id': k.agent_id } }, { term: { 'package.name': p.name } }, { term: { 'package.version': p.version } }] } });
      }
    }
    return out;
  }

  /** One clause per active exception (for must_not on SLA counts, filter for excepted counts). */
  static exceptionClauses(scope: Scope): any[] {
    const global = scope.exceptions.filter((e) => !e.agent_id && !e.package).map((e) => e.cve);
    const out: any[] = global.length ? [{ terms: { 'vulnerability.id': [...new Set(global)] } }] : [];
    for (const e of scope.exceptions.filter((x) => x.agent_id || x.package)) {
      const f: any[] = [{ term: { 'vulnerability.id': e.cve } }];
      if (e.agent_id) f.push({ term: { 'agent.id': e.agent_id } });
      if (e.package) f.push({ term: { 'package.name': e.package } });
      out.push({ bool: { filter: f } });
    }
    return out;
  }

  private scoped(scope: Scope, filter: any[] = []): any {
    const mn = VulnReader.kernelClauses(scope);
    return { bool: { filter, ...(mn.length ? { must_not: mn } : {}) } };
  }

  // ---- kernels ---------------------------------------------------------------

  /** Installed kernel packages per host, for the scope (one composite over kernel-named packages only). */
  async kernelPackages(): Promise<Map<string, Array<{ name: string; version?: string; abi: string; findings: number }>>> {
    const buckets = await this.composite(
      [{ agent: { terms: { field: 'agent.id' } } }, { name: { terms: { field: 'package.name' } } }, { version: { terms: { field: 'package.version', missing_bucket: true } } }],
      undefined, 1000,
      { bool: { should: [{ prefix: { 'package.name': 'linux-' } }, { prefix: { 'package.name': 'kernel' } }], minimum_should_match: 1 } }
    );
    const out = new Map<string, Array<{ name: string; version?: string; abi: string; findings: number }>>();
    for (const b of buckets) {
      const name = String(b.key.name);
      const version = b.key.version === null || b.key.version === undefined ? undefined : String(b.key.version);
      const abi = kernelAbi(name, version);
      if (!abi) continue;
      const id = String(b.key.agent);
      if (!out.has(id)) out.set(id, []);
      out.get(id)!.push({ name, version, abi, findings: b.doc_count });
    }
    return out;
  }

  /** Build the kernel part of the scope from the running kernel of each host. */
  async kernelScope(running: Map<string, string>): Promise<Map<string, KernelScope>> {
    const pkgs = await this.kernelPackages();
    const out = new Map<string, KernelScope>();
    for (const [agent, list] of pkgs) {
      const uname = running.get(agent);
      if (!uname) continue;
      const live = list.filter((p) => abiMatchesRunning(p.abi, uname));
      // Safety: if no installed kernel package matches what is running
      // (custom kernel, unexpected naming) nothing is left out for this host.
      if (!live.length) continue;
      const inactive = list.filter((p) => !abiMatchesRunning(p.abi, uname)).map((p) => ({ name: p.name, version: p.version, abi: p.abi }));
      const runningAbi = live[0].abi;
      const newer = list.filter((p) => cmpVersion(p.abi, runningAbi) > 0).sort((a, b) => cmpVersion(b.abi, a.abi))[0];
      out.set(agent, { agent_id: agent, running: uname, running_pkg: live.sort((a, b) => b.findings - a.findings)[0].name, inactive, newest: newer ? { name: newer.name, abi: newer.abi } : undefined });
    }
    return out;
  }

  /**
   * CVEs on the running kernel that the installed newer kernel does not
   * have — rebooting fixes them. Returns agent -> CVE ids.
   */
  async rebootFixes(scope: Scope): Promise<Map<string, Set<string>>> {
    const out = new Map<string, Set<string>>();
    for (const k of scope.kernels.values()) {
      if (!k.newest || !k.running_pkg) continue;
      const ids = async (pkg: string) => {
        const body = await this.search({ size: 0, query: { bool: { filter: [{ term: { 'agent.id': k.agent_id } }, { term: { 'package.name': pkg } }] } }, aggs: { c: { terms: { field: 'vulnerability.id', size: 20000 } } } });
        return new Set<string>((body?.aggregations?.c?.buckets ?? []).map((b: any) => String(b.key)));
      };
      const [cur, next] = await Promise.all([ids(k.running_pkg), ids(k.newest.name)]);
      out.set(k.agent_id, new Set([...cur].filter((c) => !next.has(c))));
    }
    return out;
  }

  // ---- aggregations ----------------------------------------------------------

  /**
   * Per host: severity counts, exact past-SLA counts (range filters, so a
   * kernel package with 8 000 CVEs costs nothing extra), the vulnerable
   * package names with their finding counts, and the packages for which the
   * vendor feed already publishes a fixed version.
   */
  async perHost(slaDays: Record<Severity, number>, scope: Scope = emptyScope(), kevIds: string[] = [], kevSlaDays?: number): Promise<Map<string, HostVulnAgg>> {
    const hosts = new Map<string, HostVulnAgg>();
    const exc = VulnReader.exceptionClauses(scope);
    const overdueAggs: Record<string, any> = {};
    for (const sev of Object.keys(slaDays) as Severity[]) {
      const wazuhSev = sev === 'Untriaged' ? '-' : sev;
      const days = Math.max(0, Math.floor(slaDays[sev]));
      // KEV CVEs are due after min(severity SLA, KEV SLA)
      const late: any = kevIds.length && kevSlaDays !== undefined && kevSlaDays < days
        ? { bool: { should: [{ range: { 'vulnerability.detected_at': { lt: `now-${days}d` } } }, { bool: { filter: [{ terms: { 'vulnerability.id': kevIds } }, { range: { 'vulnerability.detected_at': { lt: `now-${Math.max(0, Math.floor(kevSlaDays))}d` } } }] } }], minimum_should_match: 1 } }
        : { range: { 'vulnerability.detected_at': { lt: `now-${days}d` } } };
      overdueAggs[`od_${sev}`] = { filter: { bool: { filter: [{ term: { 'vulnerability.severity': wazuhSev } }, late], ...(exc.length ? { must_not: exc } : {}) } } };
    }
    const buckets = await this.composite(
      [{ agent: { terms: { field: 'agent.id' } } }],
      {
        name: { terms: { field: 'agent.name', size: 1 } },
        sev: { terms: { field: 'vulnerability.severity', size: 10 } },
        oldest: { min: { field: 'vulnerability.detected_at' } },
        pkgs: { terms: { field: 'package.name', size: 10000 } },
        fixpub: { filter: { prefix: { 'vulnerability.scanner.condition': 'Package less than' } }, aggs: { p: { terms: { field: 'package.name', size: 2000 }, aggs: { v: { terms: { field: 'vulnerability.scanner.condition', size: 1, order: { _key: 'desc' } } } } } } },
        ...(exc.length ? { excepted: { filter: { bool: { should: exc, minimum_should_match: 1 } } } } : {}),
        ...overdueAggs,
      },
      500,
      this.scoped(scope)
    );
    for (const b of buckets) {
      const id = String(b.key.agent);
      const h: HostVulnAgg = { agent_id: id, agent_name: String(b.name?.buckets?.[0]?.key ?? id), counts: zeroSev(), overdue: zeroSev(), total: 0, oldest: b.oldest?.value_as_string, packages: new Map(), fixPublished: new Map(), excepted: b.excepted?.doc_count ?? 0 };
      for (const s of b.sev?.buckets ?? []) { h.counts[normSeverity(s.key)] += s.doc_count; h.total += s.doc_count; }
      for (const sev of Object.keys(slaDays) as Severity[]) h.overdue[sev] = b[`od_${sev}`]?.doc_count ?? 0;
      for (const p of b.pkgs?.buckets ?? []) h.packages.set(String(p.key), p.doc_count);
      for (const p of b.fixpub?.p?.buckets ?? []) h.fixPublished.set(String(p.key), { count: p.doc_count, fixed: fixedVersionOf(p.v?.buckets?.[0]?.key) ?? '' });
      hosts.set(id, h);
    }
    return hosts;
  }

  /** Findings per host that the kernel scope leaves out. */
  async inactiveCounts(scope: Scope): Promise<Map<string, number>> {
    const out = new Map<string, number>();
    const cl = VulnReader.kernelClauses(scope);
    if (!cl.length) return out;
    const body = await this.search({ size: 0, query: { bool: { should: cl, minimum_should_match: 1 } }, aggs: { a: { terms: { field: 'agent.id', size: 10000 } } } });
    for (const b of body?.aggregations?.a?.buckets ?? []) out.set(String(b.key), b.doc_count);
    return out;
  }

  /** The CVEs (with severity) behind given packages on one host — only asked for packages that have an update pending. */
  async cvesForPackages(agentId: string, packages: string[]): Promise<Map<string, Array<{ id: string; severity: Severity }>>> {
    const out = new Map<string, Array<{ id: string; severity: Severity }>>();
    if (!packages.length) return out;
    const body = await this.search({
      size: 0, query: { bool: { filter: [{ term: { 'agent.id': agentId } }, { terms: { 'package.name': packages } }] } },
      aggs: { p: { terms: { field: 'package.name', size: packages.length }, aggs: { c: { terms: { field: 'vulnerability.id', size: 10000 }, aggs: { s: { terms: { field: 'vulnerability.severity', size: 1 } } } } } } },
    });
    for (const p of body?.aggregations?.p?.buckets ?? []) {
      out.set(String(p.key), (p.c?.buckets ?? []).map((c: any) => ({ id: String(c.key), severity: normSeverity(c.s?.buckets?.[0]?.key) })));
    }
    return out;
  }

  /** Per CVE: metadata (from one representative finding) and the hosts × packages it affects (inactive kernels left out). */
  async perCve(scope: Scope = emptyScope()): Promise<CveAgg[]> {
    const buckets = await this.composite(
      [{ cve: { terms: { field: 'vulnerability.id' } } }],
      {
        first: { min: { field: 'vulnerability.detected_at' } },
        meta: { top_hits: { size: 1, _source: ['vulnerability.severity', 'vulnerability.score', 'vulnerability.description', 'vulnerability.reference', 'vulnerability.published_at', 'vulnerability.under_evaluation'] } },
        hosts: { terms: { field: 'agent.id', size: 5000 }, aggs: { name: { terms: { field: 'agent.name', size: 1 } }, pkgs: { terms: { field: 'package.name', size: 100 } }, first: { min: { field: 'vulnerability.detected_at' } } } },
      },
      1000,
      this.scoped(scope)
    );
    return buckets.map((b: any) => {
      const v = src(b.meta?.hits?.hits?.[0])?.vulnerability ?? {};
      return {
        id: String(b.key.cve),
        severity: normSeverity(v.severity),
        score: typeof v.score?.base === 'number' ? v.score.base : undefined,
        cvss_version: v.score?.version ? String(v.score.version) : undefined,
        description: v.description ? String(v.description).slice(0, 2000) : undefined,
        reference: v.reference ? String(v.reference).split(',')[0].trim() : undefined,
        published_at: v.published_at || undefined,
        first_detected_at: b.first?.value_as_string ?? new Date().toISOString(),
        under_evaluation: Boolean(v.under_evaluation),
        hosts: (b.hosts?.buckets ?? []).map((h: any) => ({
          agent_id: String(h.key), agent_name: String(h.name?.buckets?.[0]?.key ?? h.key), packages: (h.pkgs?.buckets ?? []).map((p: any) => String(p.key)), detected_at: h.first?.value_as_string,
        })),
      };
    });
  }

  private toRow(h: any): VulnRow {
    const s = src(h);
    const condition = s.vulnerability?.scanner?.condition ? String(s.vulnerability.scanner.condition) : undefined;
    const fixed = fixedVersionOf(condition);
    return {
      cve: String(s.vulnerability?.id ?? ''), severity: normSeverity(s.vulnerability?.severity),
      score: typeof s.vulnerability?.score?.base === 'number' ? s.vulnerability.score.base : undefined,
      agent_id: String(s.agent?.id ?? ''), agent_name: String(s.agent?.name ?? ''),
      package: String(s.package?.name ?? ''), version: s.package?.version ? String(s.package.version) : undefined,
      condition, fixed_version: fixed, fix_esm: isEsmVersion(fixed) || undefined,
      detected_at: String(s.vulnerability?.detected_at ?? ''), published_at: s.vulnerability?.published_at ? String(s.vulnerability.published_at) : undefined,
    };
  }

  private static readonly ROW_FIELDS = ['vulnerability.id', 'vulnerability.severity', 'vulnerability.score', 'vulnerability.detected_at', 'vulnerability.published_at', 'vulnerability.scanner.condition', 'agent.id', 'agent.name', 'package.name', 'package.version'];
  private static readonly SEV_ORDER: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, '-': 4, Untriaged: 4 };

  async rows(filter: any[], size = 10000): Promise<VulnRow[]> {
    const body = await this.search({
      size, _source: VulnReader.ROW_FIELDS, query: { bool: { filter } },
      sort: [{ 'vulnerability.score.base': { order: 'desc', missing: '_last', unmapped_type: 'float' } }, { 'vulnerability.detected_at': 'asc' }],
    });
    const rows = (body?.hits?.hits ?? []).map((h: any) => this.toRow(h));
    return rows.sort((a: VulnRow, b: VulnRow) => (VulnReader.SEV_ORDER[a.severity] ?? 5) - (VulnReader.SEV_ORDER[b.severity] ?? 5) || (b.score ?? 0) - (a.score ?? 0));
  }

  rowsForHost = (agentId: string) => this.rows([{ term: { 'agent.id': agentId } }]);
  rowsForCve = (cve: string) => this.rows([{ term: { 'vulnerability.id': cve } }]);

  /** New detections per day by severity (fleet, inactive kernels left out). */
  async trend(days: number, scope: Scope = emptyScope()): Promise<Array<{ ts: string; Critical: number; High: number; Medium: number; Low: number }>> {
    const body = await this.search({
      size: 0, query: this.scoped(scope, [{ range: { 'vulnerability.detected_at': { gte: `now-${days}d/d` } } }]),
      aggs: { t: { date_histogram: { field: 'vulnerability.detected_at', calendar_interval: '1d', min_doc_count: 0 }, aggs: { s: { terms: { field: 'vulnerability.severity', size: 6 } } } } },
    });
    return (body?.aggregations?.t?.buckets ?? []).map((b: any) => {
      const row: any = { ts: b.key_as_string, Critical: 0, High: 0, Medium: 0, Low: 0 };
      for (const s of b.s?.buckets ?? []) if (s.key in row) row[s.key] = s.doc_count;
      return row;
    });
  }

  /** Open findings by age bucket and severity (exceptions and inactive kernels left out). */
  async aging(scope: Scope = emptyScope()): Promise<Array<{ bucket: string; Critical: number; High: number; Medium: number; Low: number }>> {
    const q = this.scoped(scope);
    const exc = VulnReader.exceptionClauses(scope);
    if (exc.length) q.bool.must_not = [...(q.bool.must_not ?? []), ...exc];
    const ranges = [{ key: '0–7 days', from: 'now-7d' }, { key: '8–30 days', from: 'now-30d', to: 'now-7d' }, { key: '31–90 days', from: 'now-90d', to: 'now-30d' }, { key: '91–180 days', from: 'now-180d', to: 'now-90d' }, { key: '> 180 days', to: 'now-180d' }];
    const body = await this.search({ size: 0, query: q, aggs: { r: { date_range: { field: 'vulnerability.detected_at', ranges }, aggs: { s: { terms: { field: 'vulnerability.severity', size: 6 } } } } } });
    const byKey = new Map<string, any>((body?.aggregations?.r?.buckets ?? []).map((b: any) => [b.key, b]));
    return ranges.map((r) => {
      const row: any = { bucket: r.key, Critical: 0, High: 0, Medium: 0, Low: 0 };
      for (const s of byKey.get(r.key)?.s?.buckets ?? []) if (s.key in row) row[s.key] = s.doc_count;
      return row;
    });
  }

  /** Does the pattern resolve to anything? (for the status line) */
  async count(): Promise<number> {
    try {
      const r = await this.client.count({ index: this.pattern, ignore_unavailable: true, allow_no_indices: true } as any);
      return (r.body as any)?.count ?? 0;
    } catch { return 0; }
  }
}
