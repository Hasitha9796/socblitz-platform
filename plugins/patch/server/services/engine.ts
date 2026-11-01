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
} from '../../common';
import { Store, INDEX } from './store';
import { ManagerApi, ManagerAgent } from './manager';
import { RemoteService, ScanResult } from './remote';
import { VulnReader } from './vulns';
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
  }

  // ---- settings / status ---------------------------------------------

  async settings(): Promise<PatchSettings> {
    if (this.cachedSettings && Date.now() - this.cachedSettings.at < 30000) return this.cachedSettings.value;
    const stored = await this.store.get<Partial<PatchSettings>>(INDEX.settings, 'settings').catch(() => undefined);
    const value: PatchSettings = { ...DEFAULT_SETTINGS, ...(stored ?? {}), sla_days: { ...DEFAULT_SETTINGS.sla_days, ...(stored?.sla_days ?? {}) }, compliance: { ...DEFAULT_SETTINGS.compliance, ...(stored?.compliance ?? {}) }, id: 'settings' };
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
    };
  }

  private applyEndpoint(h: PatchHost, e: Endpoint) {
    h.agent_name = e.agent.name; h.ip = e.agent.ip; h.agent_status = e.agent.status; h.groups = e.agent.group ?? [];
    if (h.os === 'unknown' || !h.scanned_at) h.os = e.os;
    if (!h.os_name && e.agent.os?.name) h.os_name = [e.agent.os.name, e.agent.os.version].filter(Boolean).join(' ');
    h.client_id = e.client?.client_id; h.client_online = e.client?.online;
  }

  // ---- sync -----------------------------------------------------------

  async sync(): Promise<void> {
    if (this.syncing) return;
    this.syncing = true;
    const t0 = Date.now();
    try {
      const s = await this.settings();
      const ts = now();
      const [endpoints, perHost, perCve, hostDocs, updateDocs] = await Promise.all([
        this.endpoints(),
        this.vulns.perHost(s.sla_days),
        this.vulns.perCve(),
        this.store.all<PatchHost>(INDEX.hosts, { match_all: {} }),
        this.store.all<PatchUpdate>(INDEX.updates, { match_all: {} }, ['id', 'agent_id', 'name', 'cves', 'max_severity', 'excluded']),
      ]);
      const hosts = new Map(hostDocs.map((h) => [h.id, h]));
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
      const nowMs = Date.now();

      // agents the manager no longer knows (and their update rows) go away —
      // but only when the manager actually answered with a fleet
      const gone = endpoints.size ? [...hosts.keys()].filter((id) => !endpoints.has(id)) : [];
      for (const id of gone) hosts.delete(id);

      // 1. host docs: agent facts + vulnerability counts + CVE ↔ update links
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
        // packages that are both vulnerable and have an update pending
        const avail = updatesByHost.get(id);
        const fixablePkgs = v && avail ? [...v.packages.keys()].filter((p) => avail.has(p)) : [];
        h.vulns_fixable = fixablePkgs.reduce((a, p) => a + (v!.packages.get(p) ?? 0), 0);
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
        this.score(h, s);
        alerts.push(...this.hostAlerts(h, s));
        h.updated_at = ts;
      }

      // 2. CVE summaries
      const cveDocs: CveSummary[] = perCve.map((c) => {
        let fixableHosts = 0;
        for (const hh of c.hosts) {
          const avail = updatesByHost.get(hh.agent_id);
          if (avail && hh.packages.some((p) => avail.has(p))) fixableHosts++;
        }
        const sla = s.sla_days[c.severity] ?? 30;
        const due = Date.parse(c.first_detected_at) + sla * DAY;
        return {
          id: c.id, severity: c.severity, score: c.score, cvss_version: c.cvss_version, description: c.description, reference: c.reference, published_at: c.published_at,
          first_detected_at: c.first_detected_at, hosts: c.hosts.map((x) => x.agent_id), host_names: c.hosts.map((x) => x.agent_name), hosts_count: c.hosts.length,
          packages: [...new Set(c.hosts.flatMap((x) => x.packages))].sort(), fixable_hosts: fixableHosts, sla_due_at: new Date(due).toISOString(), overdue: nowMs > due,
          under_evaluation: c.under_evaluation, synced_at: ts,
        };
      });

      // 3. persist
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
      this.hostCount = hosts.size;
      if (alerts.length && s.alert_to_wazuh) await this.forward(alerts);
      this.lastSync = ts;
      this.lastSyncError = undefined;
      this.lastSyncMs = Date.now() - t0;
      this.logger.info(`socblitzPatch: sync done in ${this.lastSyncMs}ms — ${hosts.size} hosts, ${cveDocs.length} CVEs, ${changedUpdates.length} update links changed, ${alerts.length} alerts`);
    } finally {
      this.syncing = false;
    }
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
    if (h.reboot_required) {
      const days = h.reboot_pending_since ? (Date.now() - Date.parse(h.reboot_pending_since)) / DAY : 0;
      d.push({ reason: days > s.reboot_grace_days ? `reboot pending for ${Math.floor(days)} days` : 'reboot pending', points: days > s.reboot_grace_days ? 15 : 10 });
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
