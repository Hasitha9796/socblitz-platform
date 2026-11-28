/*
 * The engine owns the fleet picture:
 *
 *  sync()      every N minutes — reads the vulnerability detector's index,
 *              the manager's agent list and the Digital Forensics client list,
 *              and rewrites wazuh-socblitz-patch-hosts / -cves; ties CVEs to the
 *              updates each host can install; scores compliance; forwards
 *              compliance changes, SLA breaches and long-pending reboots to
 *              the manager as alerts.
 *  scanHost()  one endpoint scan (over Digital Forensics) → its updates rows and
 *              host doc. The periodic fleet scan and the post-patch re-scan
 *              both go through here.
 *
 * Only one dashboard node should run the timers (socblitz_patch.scheduler).
 */
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import {
  Compliance, complianceOf, DEFAULT_SETTINGS, EngineStatus, OsFamily, PatchHost, PatchSettings, PatchUpdate, CveSummary, Severity, zeroSev,
  CveStatus, cveRisk, SevCounts, exceptionActive, EXCEPTION_LABEL, FindingException, PostureSnapshot, PriorityCounts, Remediation, zeroPrio,
} from '../../common';
import { Store, INDEX } from './store';
import { ManagerApi, ManagerAgent } from './manager';
import { RemoteService, ScanResult } from './remote';
import { VulnReader, Scope, emptyScope, kernelAbi, isEsmVersion } from './vulns';
import { IntelService } from './intel';
import type { ForensicsContract, VrClientInfo, WazuhMonitoringAgent } from '../types';

const now = () => new Date().toISOString();
const DAY = 86400000;

export function osFamily(platform?: string, name?: string): OsFamily {
  const p = `${platform ?? ''} ${name ?? ''}`.toLowerCase();
  if (p.includes('win')) return 'windows';
  if (p.includes('darwin') || p.includes('mac')) return 'darwin';
  if (p.trim()) return 'linux';
  return 'unknown';
}

export interface Endpoint { agent: ManagerAgent; os: OsFamily; client?: VrClientInfo }

export interface EngineOptions { scheduler: boolean; vulnPattern: string; concurrency: number }

export class Engine {
  readonly store: Store;
  readonly vulns: VulnReader;
  readonly intel: IntelService;
  /** what the last sync left out / found fixable by reboot, for the detail views */
  lastScope: Scope = emptyScope();
  lastRebootFix = new Map<string, Set<string>>();
  private cachedSettings?: { at: number; value: PatchSettings };
  private timers: NodeJS.Timeout[] = [];
  private syncing = false;
  private lastSync?: string;
  private lastSyncError?: string;
  private lastSyncMs?: number;
  private nextSync?: string;
  scanning = false;
  scanProgress?: { done: number; total: number };
  lastScan?: string;
  lastScanError?: string;
  private nextScan?: string;
  private hostCount = 0;
  /** Set by the plugin so the periodic fleet scan can be started as a run. */
  onScanDue?: () => Promise<void>;

  constructor(
    client: OpenSearchClient,
    readonly manager: ManagerApi,
    readonly remote: RemoteService | undefined,
    readonly forensics: ForensicsContract | undefined,
    private readonly logger: Logger,
    readonly opts: EngineOptions
  ) {
    this.store = new Store(client, logger);
    this.vulns = new VulnReader(client, opts.vulnPattern);
    this.intel = new IntelService(this.store, logger);
  }

  // ---- settings / status ---------------------------------------------

  async settings(): Promise<PatchSettings> {
    if (this.cachedSettings && Date.now() - this.cachedSettings.at < 30000) return this.cachedSettings.value;
    const stored = await this.store.get<Partial<PatchSettings>>(INDEX.settings, 'settings').catch(() => undefined);
    const value: PatchSettings = { ...DEFAULT_SETTINGS, ...(stored ?? {}), sla_days: { ...DEFAULT_SETTINGS.sla_days, ...(stored?.sla_days ?? {}) }, compliance: { ...DEFAULT_SETTINGS.compliance, ...(stored?.compliance ?? {}) }, group_criticality: { ...(stored?.group_criticality ?? {}) }, id: 'settings' };
    this.cachedSettings = { at: Date.now(), value };
    return value;
  }

  async saveSettings(s: PatchSettings): Promise<PatchSettings> {
    await this.store.put(INDEX.settings, s);
    this.cachedSettings = undefined;
    this.vulns.setPattern(s.vuln_pattern);
    return s;
  }

  status(): EngineStatus {
    const a = this.remote?.artifactStatus;
    return {
      forensics: Boolean(this.remote?.available), artifact_ok: Boolean(a?.installed), artifact_error: a?.error, scheduler: this.opts.scheduler,
      vuln_pattern: this.vulns.pattern, syncing: this.syncing, last_sync: this.lastSync, last_sync_error: this.lastSyncError, last_sync_duration_ms: this.lastSyncMs,
      next_sync: this.nextSync, scanning: this.scanning, scan_progress: this.scanProgress, last_scan: this.lastScan, last_scan_error: this.lastScanError, next_scan: this.nextScan,
      hosts: this.hostCount,
    };
  }

  // ---- lifecycle ------------------------------------------------------

  async start() {
    await this.store.ensureIndices().catch((e) => this.logger.warn(`socblitzPatch: indices not ready yet: ${e?.message ?? e}`));
    if (this.remote?.available) await this.remote.installArtifact();
    const last = await this.store.search<PatchHost>(INDEX.hosts, { query: { exists: { field: 'scanned_at' } }, sort: [{ scanned_at: 'desc' }], _source: ['scanned_at'] }, 1).catch(() => []);
    this.lastScan = last[0]?.scanned_at;
    const s = await this.settings();
    this.vulns.setPattern(s.vuln_pattern);
    if (!this.opts.scheduler) return;
    // first sync shortly after start, then on the configured interval
    this.nextSync = new Date(Date.now() + 20000).toISOString();
    this.timers.push(setTimeout(() => this.syncSafe(), 20000));
    this.timers.push(setInterval(() => this.syncSafe(), Math.max(5, s.sync_interval_minutes) * 60000));
    // scan check every minute: scan when the last fleet scan is older than the interval
    this.timers.push(setInterval(() => this.scanCheck().catch((e) => this.logger.warn(`socblitzPatch: scan check failed: ${e?.message ?? e}`)), 60000));
    this.timers.push(setTimeout(() => this.scanCheck().catch(() => undefined), 90000));
  }

  stop() { for (const t of this.timers) clearTimeout(t as any); this.timers = []; }

  private async syncSafe() {
    const s = await this.settings();
    this.nextSync = new Date(Date.now() + Math.max(5, s.sync_interval_minutes) * 60000).toISOString();
    try { await this.sync(); } catch (e: any) { this.lastSyncError = e?.message ?? String(e); this.logger.error(`socblitzPatch: sync failed: ${this.lastSyncError}`); }
  }

  private async scanCheck() {
    const s = await this.settings();
    if (!s.scan_enabled || !this.remote?.available || this.scanning || !this.onScanDue) { this.nextScan = undefined; return; }
    const due = (this.lastScan ? Date.parse(this.lastScan) : 0) + s.scan_interval_hours * 3600000;
    this.nextScan = new Date(due).toISOString();
    if (Date.now() >= due) await this.onScanDue();
  }

  // ---- endpoints ------------------------------------------------------

  /** Manager agents joined with Digital Forensics clients (by hostname / fqdn / ip, as socblitzForensics does it). */
  async endpoints(): Promise<Map<string, Endpoint>> {
    const agents = await this.manager.agents();
    const clients = this.remote && this.forensics ? await this.remote.clients().catch((e) => { this.logger.warn(`socblitzPatch: Digital Forensics client list failed: ${e?.message ?? e}`); return [] as VrClientInfo[]; }) : [];
    const byAgent = new Map<string, VrClientInfo>();
    if (this.forensics && clients.length) {
      const joined = this.forensics.wazuh.correlate(
        agents.map<WazuhMonitoringAgent>((a) => ({ id: a.id, name: a.name, ip: a.ip, status: a.status, os_name: a.os?.name ?? '', os_platform: a.os?.platform ?? '', version: a.version ?? '', last_keepalive: '', group: a.group ?? [] })),
        clients
      );
      for (const e of joined) if (e.wazuh && e.velociraptor) byAgent.set(e.wazuh.id, e.velociraptor);
    }
    const out = new Map<string, Endpoint>();
    for (const a of agents) out.set(a.id, { agent: a, os: osFamily(a.os?.platform, a.os?.name), client: byAgent.get(a.id) });
    return out;
  }

  private blankHost(id: string): PatchHost {
    return {
      id, agent_name: id, groups: [], os: 'unknown', updates_total: 0, updates_security: 0, reboot_required: false,
      vulns: zeroSev(), vulns_total: 0, vulns_overdue: zeroSev(), vulns_fixable: 0, score: 0, compliance: 'unknown', deductions: [], updated_at: now(),
      vulns_inactive_kernel: 0, vulns_fixed_by_reboot: 0, vulns_fix_not_offered: 0, vulns_fix_esm: 0, vulns_excepted: 0,
      criticality: 3, risk: 0, risk_factors: [], max_cve_risk: 0, kev_count: 0, priority: zeroPrio(),
    };
  }

  private applyEndpoint(h: PatchHost, e: Endpoint) {
    h.agent_name = e.agent.name; h.ip = e.agent.ip; h.agent_status = e.agent.status; h.groups = e.agent.group ?? [];
    if (h.os === 'unknown' || !h.scanned_at) h.os = e.os;
    if (!h.os_name && e.agent.os?.name) h.os_name = [e.agent.os.name, e.agent.os.version].filter(Boolean).join(' ');
    h.client_id = e.client?.client_id; h.client_online = e.client?.online;
  }

  // ---- sync -----------------------------------------------------------

  /** Active exceptions (and expired ones not alerted yet). */
  async exceptions(): Promise<FindingException[]> {
    return this.store.all<FindingException>(INDEX.exceptions, { match_all: {} }).catch(() => []);
  }

  /** Running kernel per agent: the endpoint scan's uname -r, else the manager's os.uname. */
  private runningKernels(hosts: Map<string, PatchHost>, endpoints: Map<string, Endpoint>): Map<string, string> {
    const out = new Map<string, string>();
    for (const [id, e] of endpoints) {
      const h = hosts.get(id);
      const fromScan = h?.scanned_at && h.os === 'linux' ? h.kernel : undefined;
      const parts = (e.agent.os?.uname ?? '').split('|').map((x) => x.trim());
      const fromManager = parts[0]?.toLowerCase() === 'linux' ? parts[2] : undefined;
      const k = fromScan || fromManager;
      if (k) out.set(id, k);
    }
    return out;
  }

  private criticalityOf(h: PatchHost, s: PatchSettings): number {
    if (h.criticality_override) return h.criticality_override;
    const fromGroups = h.groups.map((g) => s.group_criticality?.[g]).filter((x): x is number => typeof x === 'number');
    return fromGroups.length ? Math.max(...fromGroups) : 3;
  }

  async sync(): Promise<void> {
    if (this.syncing) return;
    this.syncing = true;
    const t0 = Date.now();
    try {
      const s = await this.settings();
      const ts = now();
      const nowMs = Date.now();
      const [endpoints, hostDocs, updateDocs, allExceptions, prevCves, state] = await Promise.all([
        this.endpoints(),
        this.store.all<PatchHost>(INDEX.hosts, { match_all: {} }),
        this.store.all<PatchUpdate>(INDEX.updates, { match_all: {} }, ['id', 'agent_id', 'name', 'cves', 'max_severity', 'excluded']),
        this.exceptions(),
        this.store.all<CveSummary>(INDEX.cves, { match_all: {} }, ['id', 'hosts', 'host_names', 'severity', 'priority', 'kev', 'first_detected_at', 'host_detected', 'kev_alerted_at']),
        this.store.get<{ kernel_filter?: boolean }>(INDEX.settings, 'engine-state').catch(() => undefined),
      ]);
      const hosts = new Map(hostDocs.map((h) => [h.id, { ...this.blankHost(h.id), ...h }]));
      const exceptions = allExceptions.filter((e) => exceptionActive(e, nowMs));

      // 0. scope: inactive kernels + exceptions
      const scope: Scope = { kernels: new Map(), exceptions };
      if (s.ignore_inactive_kernels) {
        try { scope.kernels = await this.vulns.kernelScope(this.runningKernels(hosts, endpoints)); } catch (e: any) { this.logger.warn(`socblitzPatch: kernel scope failed, counting every kernel: ${e?.message ?? e}`); }
      }
      const perCve = await this.vulns.perCve(scope);

      // 1. threat intel for every CVE in the fleet
      await this.intel.refresh(new Set(perCve.map((c) => c.id)), s.intel_enabled);
      const intelOf = (id: string) => (s.intel_enabled ? this.intel.get(id) : undefined);
      const kevIds = s.intel_enabled ? perCve.filter((c) => intelOf(c.id)?.kev).map((c) => c.id) : [];

      const [perHost, rebootFix, inactive] = await Promise.all([
        this.vulns.perHost(s.sla_days, scope, kevIds, s.kev_sla_days),
        this.vulns.rebootFixes(scope).catch(() => new Map<string, Set<string>>()),
        this.vulns.inactiveCounts(scope).catch(() => new Map<string, number>()),
      ]);
      this.lastScope = scope;
      this.lastRebootFix = rebootFix;

      // available updates per host: package name -> update doc
      const updatesByHost = new Map<string, Map<string, PatchUpdate>>();
      for (const u of updateDocs) {
        let m = updatesByHost.get(u.agent_id);
        if (!m) { m = new Map(); updatesByHost.set(u.agent_id, m); }
        m.set(u.name, u);
      }
      const sevRank: Record<Severity, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Untriaged: 4 };
      const changedUpdates: PatchUpdate[] = [];
      const alerts: any[] = [];

      // agents the manager no longer knows (and their update rows) go away —
      // but only when the manager actually answered with a fleet
      const gone = endpoints.size ? [...hosts.keys()].filter((id) => !endpoints.has(id)) : [];
      for (const id of gone) hosts.delete(id);

      // 2. host docs: agent facts + vulnerability counts + CVE ↔ update links + accuracy facts
      for (const [id, e] of endpoints) {
        const h = hosts.get(id) ?? this.blankHost(id);
        hosts.set(id, h);
        this.applyEndpoint(h, e);
        const v = perHost.get(id);
        h.vulns = v?.counts ?? zeroSev();
        h.vulns_total = v?.total ?? 0;
        h.vulns_overdue = v?.overdue ?? zeroSev();
        h.oldest_vuln_at = v?.oldest;
        h.vulns_synced_at = ts;
        h.vulns_excepted = v?.excepted ?? 0;
        const k = scope.kernels.get(id);
        h.running_kernel = k?.running ?? (h.os === 'linux' ? h.kernel : undefined);
        h.pending_kernel = k?.newest?.abi;
        h.vulns_inactive_kernel = inactive.get(id) ?? 0;
        h.vulns_fixed_by_reboot = rebootFix.get(id)?.size ?? 0;
        h.criticality = this.criticalityOf(h, s);
        // packages that are both vulnerable and have an update pending
        const avail = updatesByHost.get(id);
        const fixablePkgs = v && avail ? [...v.packages.keys()].filter((p) => avail.has(p)) : [];
        h.vulns_fixable = fixablePkgs.reduce((a, p) => a + (v!.packages.get(p) ?? 0), 0);
        // vendor feed has a fix, the host's repositories don't offer it (kernels are handled by the reboot logic)
        h.vulns_fix_not_offered = 0; h.vulns_fix_esm = 0;
        if (v && h.scanned_at && h.os === 'linux') {
          for (const [pkg, fp] of v.fixPublished) {
            if (avail?.has(pkg) || kernelAbi(pkg)) continue;
            if (isEsmVersion(fp.fixed)) h.vulns_fix_esm += fp.count; else h.vulns_fix_not_offered += fp.count;
          }
        }
        if (avail) {
          const linked = fixablePkgs.length ? await this.vulns.cvesForPackages(id, fixablePkgs) : new Map();
          for (const [pkg, u] of avail) {
            const l = linked.get(pkg) ?? [];
            const cves = l.map((c: { id: string }) => c.id).sort();
            const max = l.length ? l.reduce((m: Severity, c: { severity: Severity }) => (sevRank[c.severity] < sevRank[m] ? c.severity : m), 'Untriaged' as Severity) : undefined;
            if (JSON.stringify(cves) !== JSON.stringify(u.cves ?? []) || (u.max_severity ?? undefined) !== max) {
              changedUpdates.push({ ...u, cves, max_severity: max });
              u.cves = cves; u.max_severity = max;
            }
          }
        }
      }

      // 3. CVE summaries: intel, exceptions, risk, SLA
      const prevById = new Map(prevCves.map((c) => [c.id, c]));
      const excFor = (cve: string, agent: string, pkgs: string[]) => exceptions.find((x) => x.cve === cve && (!x.agent_id || x.agent_id === agent) && (!x.package || pkgs.includes(x.package)));
      const hostPrio = new Map<string, { p: PriorityCounts; max: number; kev: number }>();
      const hostOverdue = new Map<string, SevCounts>();
      const earliest = (...d: Array<string | undefined>) => d.filter((x): x is string => Boolean(x) && Number.isFinite(Date.parse(x!))).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
      const cveDocs: CveSummary[] = perCve.map((c) => {
        const intel = intelOf(c.id);
        const prevDoc = prevById.get(c.id);
        // First detection is sticky: the detector rewrites detected_at when it re-scans
        // or re-indexes, which would silently restart every SLA clock.
        const hostDetected: Record<string, string> = {};
        for (const hh of c.hosts) hostDetected[hh.agent_id] = earliest(prevDoc?.host_detected?.[hh.agent_id], hh.detected_at, hh.detected_at ? undefined : c.first_detected_at)!;
        const firstDetected = earliest(prevDoc?.first_detected_at, c.first_detected_at, ...Object.values(hostDetected)) ?? c.first_detected_at;
        let fixableHosts = 0; let excepted = 0; let rebootHosts = 0; let maxCrit = 1; let internet = false;
        const open: string[] = [];
        for (const hh of c.hosts) {
          const avail = updatesByHost.get(hh.agent_id);
          if (avail && hh.packages.some((p) => avail.has(p))) fixableHosts++;
          if (rebootFix.get(hh.agent_id)?.has(c.id)) rebootHosts++;
          if (excFor(c.id, hh.agent_id, hh.packages)) { excepted++; continue; }
          open.push(hh.agent_id);
          const h = hosts.get(hh.agent_id);
          maxCrit = Math.max(maxCrit, h?.criticality ?? 3);
          internet = internet || Boolean(h?.internet_facing);
        }
        if (!open.length) maxCrit = 3;
        const base = { severity: c.severity, score: c.score, kev: intel?.kev, kev_ransomware: intel?.kev_ransomware, epss: intel?.epss, epss_pct: intel?.epss_pct };
        const r = cveRisk(base, maxCrit, internet);
        const status: CveStatus = excepted === 0 ? 'open' : excepted >= c.hosts.length ? 'excepted' : 'partially_excepted';
        let sla = s.sla_days[c.severity] ?? 30;
        if (intel?.kev) sla = Math.min(sla, s.kev_sla_days);
        const due = Date.parse(firstDetected) + sla * DAY;
        for (const a of open) {
          if (nowMs <= Date.parse(hostDetected[a] ?? firstDetected) + sla * DAY) continue;
          let od = hostOverdue.get(a);
          if (!od) { od = zeroSev(); hostOverdue.set(a, od); }
          od[c.severity]++;
        }
        // host roll-up of open priorities
        for (const a of open) {
          let hp = hostPrio.get(a);
          if (!hp) { hp = { p: zeroPrio(), max: 0, kev: 0 }; hostPrio.set(a, hp); }
          // per-host risk uses that host's own context
          const h = hosts.get(a);
          const hr = h && (h.criticality !== maxCrit || Boolean(h.internet_facing) !== internet) ? cveRisk(base, h.criticality, Boolean(h.internet_facing)) : r;
          hp.p[hr.priority]++;
          hp.max = Math.max(hp.max, hr.risk);
          if (intel?.kev) hp.kev++;
        }
        const prev = prevDoc;
        return {
          id: c.id, severity: c.severity, score: c.score, cvss_version: c.cvss_version, description: c.description, reference: c.reference, published_at: c.published_at,
          first_detected_at: firstDetected, hosts: c.hosts.map((x) => x.agent_id), host_names: c.hosts.map((x) => x.agent_name), hosts_count: c.hosts.length,
          packages: [...new Set(c.hosts.flatMap((x) => x.packages))].sort(), fixable_hosts: fixableHosts, sla_due_at: new Date(due).toISOString(), overdue: status !== 'excepted' && nowMs > due,
          under_evaluation: c.under_evaluation, synced_at: ts,
          kev: intel?.kev || undefined, kev_added: intel?.kev_added, kev_due: intel?.kev_due, kev_ransomware: intel?.kev_ransomware || undefined, kev_action: intel?.kev_action,
          epss: intel?.epss, epss_pct: intel?.epss_pct,
          risk: r.risk, risk_factors: r.factors, priority: r.priority, max_criticality: maxCrit,
          reboot_fix_hosts: rebootHosts, excepted_hosts: excepted, status,
          kev_alerted_at: intel?.kev ? prev?.kev_alerted_at : undefined,
          host_detected: hostDetected,
        };
      });

      // 4. host risk + compliance + alerts
      for (const [id, h] of hosts) {
        if (!endpoints.has(id)) continue;
        const hp = hostPrio.get(id) ?? { p: zeroPrio(), max: 0, kev: 0 };
        // overdue = open CVEs (not package findings) past SLA, from the sticky first detection
        h.vulns_overdue = hostOverdue.get(id) ?? zeroSev();
        h.priority = hp.p; h.max_cve_risk = hp.max; h.kev_count = hp.kev;
        this.hostRisk(h);
        this.score(h, s);
        alerts.push(...this.hostAlerts(h, s));
        h.updated_at = ts;
      }

      // 5. new KEV exposure (one alert per CVE, once)
      let kevAlerts = 0;
      for (const c of cveDocs) {
        if (!c.kev || c.kev_alerted_at || c.status === 'excepted') continue;
        if (kevAlerts++ >= 50) break;
        c.kev_alerted_at = ts;
        alerts.push({ socblitz_patch: {
          type: 'kev', cve: c.id, severity: c.severity, risk: c.risk, priority: c.priority, hosts: c.host_names.slice(0, 20).join(','), hosts_count: c.hosts_count,
          fixable: c.fixable_hosts, reboot_fixes: c.reboot_fix_hosts, kev_due: c.kev_due?.slice(0, 10), ransomware: Boolean(c.kev_ransomware), agent_name: c.host_names[0], agent_id: c.hosts[0],
          message: `${c.id} (CISA KEV${c.kev_ransomware ? ', ransomware' : ''}) is open on ${c.hosts_count} host(s): ${c.host_names.slice(0, 5).join(', ')}${c.hosts_count > 5 ? '…' : ''} — ${c.fixable_hosts ? `${c.fixable_hosts} fixable with a pending update` : c.reboot_fix_hosts ? `a reboot into the installed kernel fixes it on ${c.reboot_fix_hosts}` : 'no fix offered yet'}`,
        } });
      }

      // 6. exceptions that just expired
      const expiredNow = allExceptions.filter((e) => !exceptionActive(e, nowMs) && !e.expired_alerted_at);
      for (const e of expiredNow) {
        e.expired_alerted_at = ts;
        alerts.push({ socblitz_patch: { type: 'exception_expired', cve: e.cve, agent_id: e.agent_id ?? '', agent_name: e.agent_name ?? 'all hosts', exception_type: e.type, created_by: e.created_by,
          message: `${EXCEPTION_LABEL[e.type]} for ${e.cve} on ${e.agent_name ?? 'all hosts'} expired (set by ${e.created_by}: ${e.reason.slice(0, 200)}) — the finding counts again` } });
      }

      // 7. remediations: CVE × host pairs that went away since the last sync
      const remediations: Remediation[] = [];
      const kernelFilterChanged = (state?.kernel_filter ?? !s.ignore_inactive_kernels) !== s.ignore_inactive_kernels;
      const plausible = !(perCve.length === 0 && prevCves.length > 20);   // detector index empty/rebuilding: don't call that a fix
      if (!kernelFilterChanged && plausible) {
        const nowSet = new Map(cveDocs.map((c) => [c.id, new Set(c.hosts)]));
        for (const p of prevCves) {
          const still = nowSet.get(p.id);
          (p.hosts ?? []).forEach((agent, i) => {
            if (still?.has(agent) || !endpoints.has(agent)) return;   // still there, or the agent was removed (not a fix)
            const detected = p.host_detected?.[agent] ?? p.first_detected_at;
            const days = Math.max(0, (nowMs - Date.parse(detected)) / DAY);
            let sla = s.sla_days[p.severity] ?? 30;
            if (p.kev) sla = Math.min(sla, s.kev_sla_days);
            remediations.push({ id: `${p.id}:${agent}:${ts.slice(0, 10)}`, cve: p.id, agent_id: agent, agent_name: p.host_names?.[i] ?? agent, severity: p.severity, priority: p.priority, kev: p.kev || undefined,
              detected_at: detected, fixed_at: ts, days: Math.round(days * 10) / 10, within_sla: days <= sla });
          });
        }
      }

      // 8. persist
      if (changedUpdates.length) {
        // merge partial docs: re-read full rows for the changed ids so nothing is lost
        const full = await this.store.all<PatchUpdate>(INDEX.updates, { ids: { values: changedUpdates.map((u) => u.id) } });
        const byId = new Map(full.map((u) => [u.id, u]));
        await this.store.bulk(INDEX.updates, changedUpdates.map((u) => ({ ...(byId.get(u.id) ?? u), cves: u.cves, max_severity: u.max_severity })));
      }
      await this.store.bulk(INDEX.hosts, [...hosts.values()]);
      if (gone.length) {
        await this.store.deleteByQuery(INDEX.hosts, { ids: { values: gone } });
        await this.store.deleteByQuery(INDEX.updates, { terms: { agent_id: gone } });
      }
      await this.store.bulk(INDEX.cves, cveDocs);
      await this.store.deleteByQuery(INDEX.cves, { range: { synced_at: { lt: ts } } });   // CVEs no longer reported anywhere
      if (remediations.length) await this.store.bulk(INDEX.remediations, remediations);
      if (expiredNow.length) await this.store.bulk(INDEX.exceptions, expiredNow);
      await this.store.put(INDEX.settings, { id: 'engine-state', kernel_filter: s.ignore_inactive_kernels, synced_at: ts } as any, false).catch(() => undefined);
      await this.snapshot(ts, [...hosts.values()], cveDocs).catch((e) => this.logger.warn(`socblitzPatch: posture snapshot failed: ${e?.message ?? e}`));
      this.hostCount = hosts.size;
      if (alerts.length && s.alert_to_wazuh) await this.forward(alerts);
      this.lastSync = ts;
      this.lastSyncError = undefined;
      this.lastSyncMs = Date.now() - t0;
      const inactiveTotal = [...inactive.values()].reduce((a, b) => a + b, 0);
      this.logger.info(`socblitzPatch: sync done in ${this.lastSyncMs}ms — ${hosts.size} hosts, ${cveDocs.length} CVEs (${kevIds.length} KEV), ${inactiveTotal} findings on non-running kernels left out, ${remediations.length} remediations, ${changedUpdates.length} update links changed, ${alerts.length} alerts`);
    } finally {
      this.syncing = false;
    }
  }

  /** Daily fleet posture (one doc per day, last sync of the day wins). */
  private async snapshot(ts: string, hosts: PatchHost[], cves: CveSummary[]) {
    const cvesBySev = zeroSev(); const prio = zeroPrio();
    let kev = 0; let overdue = 0; let excepted = 0;
    for (const c of cves) {
      if (c.status === 'excepted') { excepted++; continue; }
      cvesBySev[c.severity]++; prio[c.priority]++;
      if (c.kev) kev++;
      if (c.overdue) overdue++;
    }
    const scored = hosts.filter((h) => h.compliance !== 'unknown');
    const snap: PostureSnapshot = {
      id: ts.slice(0, 10), ts, cves: cvesBySev, priority: prio, kev, overdue, findings: hosts.reduce((a, h) => a + h.vulns_total, 0), hosts: hosts.length,
      hosts_compliant: hosts.filter((h) => h.compliance === 'compliant').length, avg_score: scored.length ? Math.round(scored.reduce((a, h) => a + h.score, 0) / scored.length) : 0,
      fleet_risk: hosts.length ? Math.round(hosts.reduce((a, h) => a + (h.risk ?? 0), 0) / hosts.length) : 0, excepted, inactive_kernel: hosts.reduce((a, h) => a + (h.vulns_inactive_kernel ?? 0), 0),
    };
    await this.store.put(INDEX.history, snap, false);
  }

  /**
   * Host risk 0-1000 (Qualys TruRisk-like): the worst open CVE dominates,
   * the volume of P1/P2/P3 adds with diminishing weight, and asset
   * criticality scales it (3 = neutral). Every term is listed in risk_factors.
   */
  hostRisk(h: PatchHost) {
    const f: string[] = [];
    const worst = h.max_cve_risk * 5;
    if (worst) f.push(`worst open CVE risk ${h.max_cve_risk}/100 → ${worst}`);
    const p1 = Math.min(250, 25 * h.priority.P1); if (p1) f.push(`${h.priority.P1} P1 CVE(s) → +${p1}`);
    const p2 = Math.min(150, 5 * h.priority.P2); if (p2) f.push(`${h.priority.P2} P2 CVE(s) → +${p2}`);
    const p3 = Math.min(100, Math.round(h.priority.P3 / 2)); if (p3) f.push(`${h.priority.P3} P3 CVE(s) → +${p3}`);
    let r = worst + p1 + p2 + p3;
    const mult = h.criticality / 3 * (h.internet_facing ? 1.2 : 1);
    if (mult !== 1 && r) f.push(`× ${mult.toFixed(2)} (criticality ${h.criticality}${h.internet_facing ? ', internet-facing' : ''})`);
    r *= mult;
    h.risk = Math.max(0, Math.min(1000, Math.round(r)));
    h.risk_factors = f;
  }
  // ---- scanning -------------------------------------------------------

  /** Scan one endpoint and store the result. Throws on transport failure (recorded on the host doc as scan_error too). */
  async scanHost(agentId: string, opts: { refresh?: boolean; endpoint?: Endpoint } = {}): Promise<PatchHost> {
    if (!this.remote?.available) throw Object.assign(new Error('SocBlitz Digital Forensics is not available, so endpoints cannot be scanned'), { statusCode: 503 });
    const s = await this.settings();
    const e = opts.endpoint ?? (await this.endpoints()).get(agentId);
    const h = (await this.store.get<PatchHost>(INDEX.hosts, agentId)) ?? this.blankHost(agentId);
    if (e) this.applyEndpoint(h, e);
    if (!h.client_id) throw Object.assign(new Error(`no SocBlitz Forensics client is enrolled for agent ${h.agent_name}`), { statusCode: 409 });
    const t0 = Date.now();
    let result: ScanResult;
    try {
      result = await this.remote.scan(h.client_id, h.os === 'unknown' ? 'linux' : h.os, opts.refresh ?? s.scan_refresh_index, s.scan_timeout_seconds);
    } catch (err: any) {
      h.scan_error = err?.message ?? String(err);
      h.updated_at = now();
      this.score(h, s);
      await this.store.put(INDEX.hosts, h);
      throw err;
    }
    await this.applyScan(h, result, Date.now() - t0, s);
    return h;
  }

  private async applyScan(h: PatchHost, r: ScanResult, ms: number, s: PatchSettings) {
    const ts = now();
    const prevSecurity = h.updates_security;
    const prevNames = new Set((await this.store.all<PatchUpdate>(INDEX.updates, { term: { agent_id: h.id } }, ['id', 'name', 'first_seen', 'excluded', 'excluded_by', 'excluded_note', 'cves', 'max_severity', 'security'])).map((u) => [u.name, u] as const));
    const prev = new Map(prevNames);
    const rows: PatchUpdate[] = r.updates.map((u) => {
      const p = prev.get(u.name);
      return {
        id: `${h.id}:${u.name}`, agent_id: h.id, agent_name: h.agent_name, os: r.os, name: u.name, title: u.title, kb: u.kb, current: u.current, candidate: u.candidate,
        security: u.security || Boolean(u.severity), source: u.source, arch: u.arch, size: u.size, categories: u.categories, downloaded: u.downloaded,
        cves: u.cves?.length ? u.cves : p?.cves ?? [], max_severity: p?.max_severity, first_seen: p?.first_seen ?? ts, last_seen: ts,
        excluded: p?.excluded, excluded_by: p?.excluded_by, excluded_note: p?.excluded_note,
      };
    });
    await this.store.deleteByQuery(INDEX.updates, { term: { agent_id: h.id } });
    if (rows.length) await this.store.bulk(INDEX.updates, rows);
    h.os = r.os !== 'unknown' ? r.os : h.os;
    h.os_name = r.distro || h.os_name;
    h.kernel = r.kernel;
    h.pkg_manager = r.pkg_manager;
    h.scanned_at = ts;
    h.scan_duration_ms = ms;
    h.scan_error = r.errors.length ? r.errors.join(' | ').slice(0, 1000) : undefined;
    h.updates_total = rows.length;
    h.updates_security = rows.filter((u) => u.security).length;
    if (r.reboot_required && !h.reboot_required) h.reboot_pending_since = ts;
    if (!r.reboot_required) { h.reboot_pending_since = undefined; h.reboot_alerted_at = undefined; }
    h.reboot_required = r.reboot_required;
    h.reboot_reason = r.reboot_reason;
    h.last_boot = r.last_boot;
    this.score(h, s);
    h.updated_at = ts;
    await this.store.put(INDEX.hosts, h);
    this.lastScan = ts;
    const newSec = rows.filter((u) => u.security && !prev.get(u.name)?.security).length;
    if (s.alert_to_wazuh && h.updates_security > prevSecurity && newSec > 0) {
      await this.forward([this.event(h, 'new_updates', `${h.agent_name}: ${newSec} new security update(s) available (${h.updates_security} pending)`, { new_security: newSec, security_pending: h.updates_security, updates_pending: h.updates_total })]);
    }
  }

  // ---- compliance -----------------------------------------------------

  score(h: PatchHost, s: PatchSettings) {
    const d: Array<{ reason: string; points: number }> = [];
    const stale = s.scan_interval_hours * 2 * 3600000;
    if (!h.scanned_at) {
      if (h.vulns_synced_at || h.client_id) d.push({ reason: 'never scanned for updates', points: 20 });
    } else if (Date.now() - Date.parse(h.scanned_at) > stale && s.scan_enabled) d.push({ reason: `update scan is stale (${Math.round((Date.now() - Date.parse(h.scanned_at)) / 3600000)}h)`, points: 10 });
    if (h.updates_security) d.push({ reason: `${h.updates_security} security update(s) pending`, points: Math.min(40, 4 * h.updates_security) });
    const other = h.updates_total - h.updates_security;
    if (other > 0) d.push({ reason: `${other} other update(s) pending`, points: Math.min(10, other) });
    if (h.vulns_overdue.Critical) d.push({ reason: `${h.vulns_overdue.Critical} critical CVE(s) past the ${s.sla_days.Critical}-day SLA`, points: Math.min(30, 10 * h.vulns_overdue.Critical) });
    if (h.vulns_overdue.High) d.push({ reason: `${h.vulns_overdue.High} high CVE(s) past the ${s.sla_days.High}-day SLA`, points: Math.min(20, 5 * h.vulns_overdue.High) });
    if (h.vulns_overdue.Medium) d.push({ reason: `${h.vulns_overdue.Medium} medium CVE(s) past the ${s.sla_days.Medium}-day SLA`, points: Math.min(10, 2 * h.vulns_overdue.Medium) });
    if (h.kev_count) d.push({ reason: `${h.kev_count} CISA KEV (actively exploited) CVE(s) open`, points: Math.min(20, 5 * h.kev_count) });
    if (h.reboot_required) {
      const days = h.reboot_pending_since ? (Date.now() - Date.parse(h.reboot_pending_since)) / DAY : 0;
      const fixes = h.vulns_fixed_by_reboot ? ` — clears ${h.vulns_fixed_by_reboot} kernel CVE(s)` : '';
      d.push({ reason: (days > s.reboot_grace_days ? `reboot pending for ${Math.floor(days)} days` : 'reboot pending') + fixes, points: days > s.reboot_grace_days ? 15 : 10 });
    }
    if (h.scan_error && h.scanned_at) d.push({ reason: 'last scan reported errors', points: 5 });
    h.deductions = d;
    h.score = Math.max(0, 100 - d.reduce((a, x) => a + x.points, 0));
    const next: Compliance = !h.scanned_at && !h.vulns_synced_at ? 'unknown' : complianceOf(h.score, s.compliance);
    if (next !== h.compliance) { h.previous_compliance = h.compliance; h.compliance = next; }
  }

  // ---- alerts ---------------------------------------------------------

  event(h: PatchHost, type: string, message: string, extra: Record<string, unknown> = {}) {
    return { socblitz_patch: { type, agent_id: h.id, agent_name: h.agent_name, os: h.os, compliance: h.compliance, score: h.score, message, ...extra } };
  }

  /** Compliance flips, daily SLA-breach and overdue-reboot reminders (consumes previous_compliance). */
  private hostAlerts(h: PatchHost, s: PatchSettings): any[] {
    const out: any[] = [];
    const nowMs = Date.now();
    if (h.previous_compliance && h.previous_compliance !== 'unknown' && h.previous_compliance !== h.compliance) {
      out.push(this.event(h, 'compliance', `${h.agent_name} is now ${h.compliance.replace('_', '-')} (${h.score}/100): ${h.deductions.map((d) => d.reason).join('; ') || 'no findings'}`, { previous: h.previous_compliance, reasons: h.deductions.map((d) => d.reason).join('; ') }));
    }
    h.previous_compliance = undefined;
    const overdue = h.vulns_overdue.Critical + h.vulns_overdue.High;
    if (overdue > 0 && (!h.sla_alerted_at || nowMs - Date.parse(h.sla_alerted_at) > DAY)) {
      out.push(this.event(h, 'sla', `${h.agent_name}: ${h.vulns_overdue.Critical} critical and ${h.vulns_overdue.High} high CVE(s) past their patch SLA (${h.vulns_fixable} fixable with available updates)`, { severity: h.vulns_overdue.Critical ? 'Critical' : 'High', overdue_critical: h.vulns_overdue.Critical, overdue_high: h.vulns_overdue.High, fixable: h.vulns_fixable }));
      h.sla_alerted_at = now();
    } else if (overdue === 0) h.sla_alerted_at = undefined;
    if (h.reboot_required && h.reboot_pending_since && nowMs - Date.parse(h.reboot_pending_since) > s.reboot_grace_days * DAY && (!h.reboot_alerted_at || nowMs - Date.parse(h.reboot_alerted_at) > DAY)) {
      out.push(this.event(h, 'reboot_pending', `${h.agent_name} has needed a reboot for ${Math.floor((nowMs - Date.parse(h.reboot_pending_since)) / DAY)} days (${h.reboot_reason || 'kernel/library updates'})`, { days: Math.floor((nowMs - Date.parse(h.reboot_pending_since)) / DAY), reason: h.reboot_reason }));
      h.reboot_alerted_at = now();
    }
    return out;
  }

  async forward(events: any[]) {
    if (!events.length) return;
    try {
      await this.manager.ingestEvents(events.map((e) => JSON.stringify(e)));
    } catch (e: any) {
      this.logger.warn(`socblitzPatch: could not forward ${events.length} event(s) to the manager: ${e?.message ?? e}`);
    }
  }
}
