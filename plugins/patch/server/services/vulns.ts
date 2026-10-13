/*
 * Read side of the Wazuh vulnerability detector: the manager keeps one
 * document per (agent, package, CVE) in wazuh-states-vulnerabilities-*
 * and this plugin only ever reads it (kibanaserver can read wazuh-*).
 * Everything here is aggregation-shaped so a fleet with hundreds of
 * thousands of findings still syncs in seconds.
 */
import type { OpenSearchClient } from '../../../../src/core/server';
import { normSeverity, Severity, SevCounts, VulnRow, zeroSev } from '../../common';

export interface HostVulnAgg {
  agent_id: string;
  agent_name: string;
  counts: SevCounts;
  overdue: SevCounts;            // findings older than the SLA for their severity
  total: number;
  oldest?: string;
  /** package name -> number of findings (CVEs) against it on this host */
  packages: Map<string, number>;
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
  hosts: Array<{ agent_id: string; agent_name: string; packages: string[] }>;
}

const src = (h: any) => h._source ?? {};

export class VulnReader {
  constructor(private readonly client: OpenSearchClient, public pattern: string) {}

  setPattern(p: string) { if (p && p.trim()) this.pattern = p.trim(); }

  private async search(body: any): Promise<any> {
    const r = await this.client.search({ index: this.pattern, body, ignore_unavailable: true, allow_no_indices: true } as any);
    return r.body as any;
  }

  /** Composite pagination helper. */
  private async composite(sources: any[], aggs: any, size = 500): Promise<any[]> {
    const out: any[] = [];
    let after: any;
    for (;;) {
      const body = await this.search({ size: 0, aggs: { c: { composite: { size, sources, ...(after ? { after } : {}) }, aggs } } });
      const buckets = body?.aggregations?.c?.buckets ?? [];
      out.push(...buckets);
      after = body?.aggregations?.c?.after_key;
      if (!after || buckets.length < size) break;
    }
    return out;
  }

  /**
   * Per host: severity counts, exact past-SLA counts (range filters, so a
   * kernel package with 8 000 CVEs costs nothing extra) and the vulnerable
   * package names with their finding counts.
   */
  async perHost(slaDays: Record<Severity, number>): Promise<Map<string, HostVulnAgg>> {
    const hosts = new Map<string, HostVulnAgg>();
    const overdueAggs: Record<string, any> = {};
    for (const sev of Object.keys(slaDays) as Severity[]) {
      const wazuhSev = sev === 'Untriaged' ? '-' : sev;
      overdueAggs[`od_${sev}`] = { filter: { bool: { filter: [{ term: { 'vulnerability.severity': wazuhSev } }, { range: { 'vulnerability.detected_at': { lt: `now-${Math.max(0, Math.floor(slaDays[sev]))}d` } } }] } } };
    }
    const buckets = await this.composite(
      [{ agent: { terms: { field: 'agent.id' } } }],
      {
        name: { terms: { field: 'agent.name', size: 1 } },
        sev: { terms: { field: 'vulnerability.severity', size: 10 } },
        oldest: { min: { field: 'vulnerability.detected_at' } },
        pkgs: { terms: { field: 'package.name', size: 10000 } },
        ...overdueAggs,
      },
      500
    );
    for (const b of buckets) {
      const id = String(b.key.agent);
      const h: HostVulnAgg = { agent_id: id, agent_name: String(b.name?.buckets?.[0]?.key ?? id), counts: zeroSev(), overdue: zeroSev(), total: 0, oldest: b.oldest?.value_as_string, packages: new Map() };
      for (const s of b.sev?.buckets ?? []) { h.counts[normSeverity(s.key)] += s.doc_count; h.total += s.doc_count; }
      for (const sev of Object.keys(slaDays) as Severity[]) h.overdue[sev] = b[`od_${sev}`]?.doc_count ?? 0;
      for (const p of b.pkgs?.buckets ?? []) h.packages.set(String(p.key), p.doc_count);
      hosts.set(id, h);
    }
    return hosts;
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

  /** Per CVE: metadata (from one representative finding) and the hosts × packages it affects. */
  async perCve(): Promise<CveAgg[]> {
    const buckets = await this.composite(
      [{ cve: { terms: { field: 'vulnerability.id' } } }],
      {
        first: { min: { field: 'vulnerability.detected_at' } },
        meta: { top_hits: { size: 1, _source: ['vulnerability.severity', 'vulnerability.score', 'vulnerability.description', 'vulnerability.reference', 'vulnerability.published_at', 'vulnerability.under_evaluation'] } },
        hosts: { terms: { field: 'agent.id', size: 5000 }, aggs: { name: { terms: { field: 'agent.name', size: 1 } }, pkgs: { terms: { field: 'package.name', size: 100 } } } },
      },
      1000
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
          agent_id: String(h.key), agent_name: String(h.name?.buckets?.[0]?.key ?? h.key), packages: (h.pkgs?.buckets ?? []).map((p: any) => String(p.key)),
        })),
      };
    });
  }

  private toRow(h: any): VulnRow {
    const s = src(h);
    return {
      cve: String(s.vulnerability?.id ?? ''), severity: normSeverity(s.vulnerability?.severity),
      score: typeof s.vulnerability?.score?.base === 'number' ? s.vulnerability.score.base : undefined,
      agent_id: String(s.agent?.id ?? ''), agent_name: String(s.agent?.name ?? ''),
      package: String(s.package?.name ?? ''), version: s.package?.version ? String(s.package.version) : undefined,
      condition: s.vulnerability?.scanner?.condition ? String(s.vulnerability.scanner.condition) : undefined,
      detected_at: String(s.vulnerability?.detected_at ?? ''), published_at: s.vulnerability?.published_at ? String(s.vulnerability.published_at) : undefined,
    };
  }

  private static readonly ROW_FIELDS = ['vulnerability.id', 'vulnerability.severity', 'vulnerability.score', 'vulnerability.detected_at', 'vulnerability.published_at', 'vulnerability.scanner.condition', 'agent.id', 'agent.name', 'package.name', 'package.version'];
  private static readonly SEV_ORDER: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, '-': 4 };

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

  /** New detections per day by severity (fleet). */
  async trend(days: number): Promise<Array<{ ts: string; Critical: number; High: number; Medium: number; Low: number }>> {
    const body = await this.search({
      size: 0, query: { range: { 'vulnerability.detected_at': { gte: `now-${days}d/d` } } },
      aggs: { t: { date_histogram: { field: 'vulnerability.detected_at', calendar_interval: '1d', min_doc_count: 0 }, aggs: { s: { terms: { field: 'vulnerability.severity', size: 6 } } } } },
    });
    return (body?.aggregations?.t?.buckets ?? []).map((b: any) => {
      const row: any = { ts: b.key_as_string, Critical: 0, High: 0, Medium: 0, Low: 0 };
      for (const s of b.s?.buckets ?? []) if (s.key in row) row[s.key] = s.doc_count;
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
