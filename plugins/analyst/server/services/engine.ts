/*
 * The AI analyst engine.
 *
 *  poll    new alerts (level >= min_level, not our own / workflow audit
 *          events) are grouped into incidents: same rule + agent + key entity
 *          (source IP or user) inside group_window_min = one incident, so a
 *          brute force of 300 attempts is investigated once, not 300 times.
 *  work    queued incidents are triaged oldest first, `concurrency` at a time,
 *          inside the hourly / daily-$ budgets. Before calling the model the
 *          engine looks for a precedent: a confident (or human-confirmed)
 *          FP/benign decision on the same rule + agent + entity, or an open
 *          case it already escalated for the same key — repeats are handled
 *          like an L1 would, without a new investigation.
 *  act     FP / benign at >= close_confidence (and below never_close_level)
 *          → closed. TP / suspicious → case opened (or the open one for the
 *          key reused), alerts + IOCs + AI report attached, client emailed
 *          when confident enough and severe enough. Anything else → review.
 *          Shadow mode records what it would have done and acts on nothing.
 *
 * Every decision is also sent to the manager as a {"socblitz_analyst":…} event
 * (rules 100500-100519) so it is in the alert stream and auditable.
 */
import * as fs from 'fs';
import * as yaml from 'js-yaml';
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import {
  AlertRef, AnalystSettings, Classification, Client, DEFAULT_SETTINGS, EngineStatus, Incident, MANUAL_MINUTES_PER_INCIDENT, Overview,
  RESPONSE_LABEL, ResponseAction, SECRET_MASK, SECRET_SETTINGS, severityRank, SEVERITIES,
} from '../../common';
import { clientEmail } from './email';
import { CaseManagement } from './integrations';
import { investigate, investigateDeep, ping, RefusalError } from './llm';
import { ManagerAgent, ManagerApi } from './manager';
import { autoEligible, Responder, validatePlan, WorkflowContract } from './response';
import { INDEX, newId, Store } from './store';
import type { ToolEnv } from './tools';

interface EngineState { id: 'state'; checkpoint?: string; updated_at?: string }
interface Delta { refs: AlertRef[]; n: number; first: string; last: string; level: number }
/** One poll's grouping: incidents to create, and alerts to append to existing ones. */
type Batch = Map<string, { created?: Incident; delta?: Delta }>;
export interface EngineOptions { scheduler: boolean; wazuhAppConfigPath: string; caseServicePath: string; workflows?: () => WorkflowContract | undefined }

const OVERLAP_MS = 120000;
const BATCH = 500;
const MAX_ALERT_REFS = 50;
const QUEUE_EXPIRY_MS = 24 * 3600e3;
const ACTOR = 'ai-analyst';
const BAD: Classification[] = ['true_positive', 'suspicious'];
const OK: Classification[] = ['false_positive', 'benign'];
/** Incident fields written by triage / human decisions (see save()). */
const DECISION_FIELDS = ['status', 'verdict', 'trace', 'usage', 'precedent', 'case', 'email', 'feedback', 'decided_by', 'note', 'error', 'triaged_at', 'client', 'investigation', 'response', 'response_pending', 'updated_at'] as const;
const pendingOf = (r?: ResponseAction[]) => (r ?? []).filter((a) => a.status === 'proposed').length;
const CASE_PRIORITY: Record<string, string> = { critical: 'P1', high: 'P2', medium: 'P3', low: 'P4', informational: 'P4' };

const httpError = (status: number, message: string) => Object.assign(new Error(message), { statusCode: status });
/** Wazuh writes +0000 (no colon); normalise so Date.parse and string compares agree. */
const isoTs = (raw: any) => (raw ? new Date(String(raw).replace(/([+-]\d{2})(\d{2})$/, '$1:$2')).toISOString() : new Date().toISOString());
const glob = (pattern: string, value: string) =>
  new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, 'i').test(value);

/** The entity an incident is about: the external source, else the targeted / acting user. */
export function entityOf(a: any): Incident['entity'] {
  const d = a?.data ?? {};
  const w = d.win?.eventdata ?? {};
  const ip = d.srcip ?? w.ipAddress;
  if (ip && ip !== '-' && ip !== '::1' && ip !== '127.0.0.1') return { type: 'ip', value: String(ip) };
  const user = d.dstuser ?? d.srcuser ?? w.targetUserName ?? w.subjectUserName;
  if (user && user !== '-' && !/\$$/.test(String(user))) return { type: 'user', value: String(user).toLowerCase() };
  return { type: 'none', value: '' };
}

export class Engine {
  readonly store: Store;
  readonly cm: CaseManagement;
  readonly responder: Responder;
  /** Per-incident write chains for response decisions running in the background. */
  private readonly incidentLocks = new Map<string, Promise<unknown>>();
  private settings: AnalystSettings = { ...DEFAULT_SETTINGS };
  private clients: Client[] = [];
  private checkpoint?: string;
  private lastPollAt?: string;
  private lastPollError?: string;
  private pollTimer?: NodeJS.Timeout;
  private workTimer?: NodeJS.Timeout;
  private polling = false;
  private started = false;
  private readonly running = new Set<string>();
  /** Incidents with a response action executing in this process. */
  private readonly executing = new Set<string>();
  private readonly seen = new Map<string, number>(); // alert _id -> ms
  /** key -> open incident id, so a burst of alerts finds its incident without a search per alert. */
  private readonly openByKey = new Map<string, { id: string; last: number }>();
  private agentCache?: { at: number; agents: ManagerAgent[] };
  private budgetNote?: string;

  constructor(readonly client: OpenSearchClient, readonly manager: ManagerApi, readonly logger: Logger, readonly opts: EngineOptions) {
    this.store = new Store(client, logger);
    this.cm = new CaseManagement(client, opts.caseServicePath, logger);
    this.responder = new Responder(opts.workflows ?? (() => undefined), logger);
  }

  private async locked<T>(id: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.incidentLocks.get(id) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(fn);
    this.incidentLocks.set(id, next);
    try { return await next; } finally { if (this.incidentLocks.get(id) === next) this.incidentLocks.delete(id); }
  }

  // ------------------------------------------------------------ lifecycle

  async start(): Promise<void> {
    await this.store.ensureIndices();
    await this.loadSettings();
    await this.reloadClients();
    const state = await this.store.get<EngineState>(INDEX.settings, 'state');
    this.checkpoint = state?.checkpoint ?? new Date().toISOString();
    // investigations interrupted by a restart go back in the queue
    const stuck = await this.store.search<Incident>(INDEX.incidents, { query: { term: { status: 'triaging' } } }, 1000);
    for (const i of stuck) await this.store.put(INDEX.incidents, { ...i, status: 'queued', updated_at: new Date().toISOString() });
    const stuckDeep = await this.store.search<Incident>(INDEX.incidents, { query: { term: { 'investigation.status': 'running' } } }, 1000);
    for (const i of stuckDeep) await this.save({ ...i, investigation: { ...i.investigation!, status: 'failed', error: 'Interrupted by a dashboard restart — run it again', finished_at: new Date().toISOString() } });
    this.started = true;
    if (this.opts.scheduler) {
      this.schedulePoll(5000);
      this.workTimer = setInterval(() => this.work().catch((e) => this.logger.warn(`socblitzAnalyst: work: ${e?.message ?? e}`)), 5000);
    }
    this.logger.info(`socblitzAnalyst: engine started (${this.settings.enabled ? `enabled, ${this.settings.mode}` : 'disabled'}, checkpoint ${this.checkpoint})`);
  }

  stop() {
    if (this.pollTimer) clearTimeout(this.pollTimer);
    if (this.workTimer) clearInterval(this.workTimer);
  }

  private schedulePoll(ms: number) {
    if (this.pollTimer) clearTimeout(this.pollTimer);
    this.pollTimer = setTimeout(async () => {
      try { await this.poll(); this.lastPollError = undefined; } catch (e: any) { this.lastPollError = e?.message ?? String(e); this.logger.warn(`socblitzAnalyst: poll failed: ${this.lastPollError}`); }
      this.schedulePoll(Math.max(10, this.settings.poll_seconds) * 1000);
    }, ms);
  }

  // ------------------------------------------------------------ settings / clients

  alertsPattern(): string {
    if (this.settings.alerts_pattern) return this.settings.alerts_pattern;
    try {
      const doc = yaml.load(fs.readFileSync(this.opts.wazuhAppConfigPath, 'utf8')) as any;
      if (doc?.pattern) return String(doc.pattern);
    } catch { /* default below */ }
    return 'wazuh-alerts-*';
  }

  private async loadSettings() {
    const s = await this.store.get<AnalystSettings>(INDEX.settings, 'settings');
    this.settings = { ...DEFAULT_SETTINGS, ...(s ?? {}), id: 'settings' };
  }

  getSettings(masked = true): AnalystSettings {
    const s = { ...this.settings };
    if (masked) for (const k of SECRET_SETTINGS) if (s[k]) (s as any)[k] = SECRET_MASK;
    return s;
  }

  /** Threat-intel keys fall back to the Workflows plugin's, so they are configured once. */
  private async effectiveSettings(): Promise<AnalystSettings> {
    if (this.settings.abuseipdb_key && this.settings.virustotal_key) return this.settings;
    const wf = await this.store.get<any>('wazuh-socblitz-workflow-settings', 'settings').catch(() => undefined);
    return { ...this.settings, abuseipdb_key: this.settings.abuseipdb_key || wf?.abuseipdb_key || '', virustotal_key: this.settings.virustotal_key || wf?.virustotal_key || '' };
  }

  async saveSettings(input: Partial<AnalystSettings>, user: string): Promise<AnalystSettings> {
    const next: AnalystSettings = { ...this.settings, ...input, id: 'settings', updated_at: new Date().toISOString(), updated_by: user };
    for (const k of SECRET_SETTINGS) if ((input as any)[k] === SECRET_MASK) (next as any)[k] = (this.settings as any)[k];
    const n = (v: any, d: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, Number.isFinite(Number(v)) ? Number(v) : d));
    next.min_level = n(next.min_level, 7, 0, 16);
    next.never_close_level = n(next.never_close_level, 13, 1, 17);
    next.group_window_min = n(next.group_window_min, 60, 1, 1440);
    next.close_confidence = n(next.close_confidence, 0.85, 0.5, 1);
    next.escalate_confidence = n(next.escalate_confidence, 0.6, 0, 1);
    next.precedent_hours = n(next.precedent_hours, 24, 0, 720);
    next.max_triage_per_hour = n(next.max_triage_per_hour, 30, 1, 1000);
    next.daily_budget_usd = n(next.daily_budget_usd, 20, 0, 100000);
    next.concurrency = n(next.concurrency, 2, 1, 8);
    next.max_tool_calls = n(next.max_tool_calls, 12, 2, 40);
    next.poll_seconds = n(next.poll_seconds, 30, 10, 600);
    next.investigate_max_tool_calls = n(next.investigate_max_tool_calls, 20, 4, 60);
    if (!SEVERITIES.includes(next.investigate_min_severity)) next.investigate_min_severity = 'medium';
    if (!['off', 'propose', 'auto_low_risk'].includes(next.response_mode)) next.response_mode = 'propose';
    if (next.response_containment !== 'live') next.response_containment = 'simulate';
    if (next.enabled && !next.anthropic_api_key) throw httpError(400, 'Set an Anthropic API key before enabling the analyst');
    const was = this.settings;
    // switching on: start from now, don't triage the backlog that piled up while off
    if (next.enabled && !was.enabled) this.checkpoint = new Date().toISOString();
    await this.store.put(INDEX.settings, next);
    this.settings = next;
    if (was.response_mode !== next.response_mode || was.response_containment !== next.response_containment) {
      await this.audit('config', `AI analyst response set to ${next.response_mode} / ${next.response_containment} by ${user}`, { response_mode: next.response_mode, response_containment: next.response_containment }, true);
    }
    if (was.enabled !== next.enabled || was.mode !== next.mode) {
      await this.audit('config', `AI analyst ${next.enabled ? `enabled (${next.mode})` : 'disabled'} by ${user}`, { mode: next.mode, enabled: next.enabled }, true);
    }
    return this.getSettings();
  }

  async testConnection(input: { anthropic_api_key?: string; model?: string }): Promise<{ ok: boolean; error?: string; model?: string }> {
    const key = !input.anthropic_api_key || input.anthropic_api_key === SECRET_MASK ? this.settings.anthropic_api_key : input.anthropic_api_key;
    if (!key) return { ok: false, error: 'No API key' };
    return ping(key, input.model || this.settings.model);
  }

  async reloadClients() {
    this.clients = await this.store.search<Client>(INDEX.clients, { query: { match_all: {} }, sort: [{ 'name.keyword': 'asc' }] }, 1000);
  }
  listClients(): Client[] { return this.clients; }

  async saveClient(id: string | undefined, input: Partial<Client>, user: string): Promise<Client> {
    const prev = id ? this.clients.find((c) => c.id === id) : undefined;
    if (id && !prev) throw httpError(404, `Client ${id} not found`);
    const list = (v: any) => (Array.isArray(v) ? v : String(v ?? '').split(/[\n,]/)).map((x: any) => String(x).trim()).filter(Boolean);
    const c: Client = {
      id: prev?.id ?? newId(),
      name: String(input.name ?? prev?.name ?? '').trim().slice(0, 200),
      emails: list(input.emails ?? prev?.emails).slice(0, 20),
      agents: list(input.agents ?? prev?.agents).slice(0, 500),
      groups: list(input.groups ?? prev?.groups).slice(0, 50),
      min_email_severity: (input.min_email_severity ?? prev?.min_email_severity ?? 'medium') as any,
      notes: String(input.notes ?? prev?.notes ?? '').slice(0, 4000),
      enabled: input.enabled ?? prev?.enabled ?? true,
      updated_at: new Date().toISOString(),
      updated_by: user,
    };
    if (!c.name) throw httpError(400, 'A client needs a name');
    const bad = c.emails.filter((e) => !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e));
    if (bad.length) throw httpError(400, `Not an email address: ${bad.join(', ')}`);
    await this.store.put(INDEX.clients, c);
    await this.reloadClients();
    return c;
  }

  async deleteClient(id: string) {
    await this.store.delete(INDEX.clients, id);
    await this.reloadClients();
  }

  async agents(): Promise<ManagerAgent[]> {
    if (this.agentCache && Date.now() - this.agentCache.at < 300000) return this.agentCache.agents;
    const agents = await this.manager.agents();
    this.agentCache = { at: Date.now(), agents };
    return agents;
  }

  /** The client an agent belongs to: explicit id/name/glob first, then Wazuh group. */
  async clientOf(agent: { id?: string; name?: string; group?: string[] }): Promise<Client | undefined> {
    const active = this.clients.filter((c) => c.enabled);
    const id = String(agent.id ?? '');
    const name = String(agent.name ?? '');
    const byAgent = active.find((c) => c.agents.some((p) => p === id || (id && p === id.padStart(3, '0')) || (name && glob(p, name))));
    if (byAgent) return byAgent;
    let groups = agent.group;
    if (!groups && id) groups = (await this.agents().catch(() => [] as ManagerAgent[])).find((a) => a.id === id)?.group;
    return active.find((c) => c.groups.some((g) => (groups ?? []).includes(g)));
  }

  // ------------------------------------------------------------ poll → incidents

  private alertQuery(from: string): any {
    const s = this.settings;
    const mustNot: any[] = [{ exists: { field: 'data.socblitz_analyst' } }, { exists: { field: 'data.socblitz_workflow' } }];
    if (s.ignore_rule_ids.length) mustNot.push({ terms: { 'rule.id': s.ignore_rule_ids } });
    if (s.ignore_groups.length) mustNot.push({ terms: { 'rule.groups': s.ignore_groups } });
    return { bool: { filter: [{ range: { timestamp: { gt: from } } }, { range: { 'rule.level': { gte: s.min_level } } }], must_not: mustNot } };
  }

  private async poll(): Promise<void> {
    if (!this.started || this.polling) return;
    this.polling = true;
    try {
      this.lastPollAt = new Date().toISOString();
      const pollStart = new Date().toISOString();
      if (!this.settings.enabled) {
        this.checkpoint = pollStart;
        await this.saveState();
        return;
      }
      const from = new Date(Date.parse(this.checkpoint ?? pollStart) - OVERLAP_MS).toISOString();
      let searchAfter: any[] | undefined;
      let maxTs = this.checkpoint;
      const batch: Batch = new Map();
      for (let page = 0; page < 10; page++) {
        const r = await this.client.search({
          index: this.alertsPattern(), size: BATCH, ignore_unavailable: true,
          body: { query: this.alertQuery(from), sort: [{ timestamp: 'asc' }, { _id: 'asc' }], ...(searchAfter ? { search_after: searchAfter } : {}) },
        } as any);
        const hits: any[] = (r.body as any)?.hits?.hits ?? [];
        for (const h of hits) {
          const ts = isoTs(h._source?.timestamp);
          if (!maxTs || ts > maxTs) maxTs = ts;
          if (this.seen.has(h._id)) continue;
          this.seen.set(h._id, Date.now());
          await this.attach(h, ts, batch).catch((e) => this.logger.warn(`socblitzAnalyst: group alert ${h._id}: ${e?.message ?? e}`));
        }
        if (hits.length < BATCH) break;
        searchAfter = hits[hits.length - 1].sort;
      }
      await this.flush(batch);
      if (maxTs && maxTs > (this.checkpoint ?? '')) this.checkpoint = maxTs < pollStart ? maxTs : pollStart;
      await this.saveState();
      this.prune();
    } finally {
      this.polling = false;
    }
  }

  /** Put one alert into its incident (existing inside the window, else a new queued one). */
  private async attach(h: any, ts: string, batch: Batch): Promise<void> {
    const a = h._source ?? {};
    const entity = entityOf(a);
    const key = `${a.rule?.id}|${a.agent?.id ?? '000'}|${entity?.value ?? ''}`;
    const windowMs = this.settings.group_window_min * 60000;
    const ref: AlertRef = { id: h._id, index: h._index, timestamp: ts, level: Number(a.rule?.level) || 0 };

    let id: string | undefined;
    const known = this.openByKey.get(key);
    if (known && Date.parse(ts) - known.last <= windowMs) id = known.id;
    if (!id) {
      const found = await this.store.search<Incident>(INDEX.incidents, {
        query: { bool: { filter: [{ term: { key } }, { range: { last_seen: { gte: new Date(Date.parse(ts) - windowMs).toISOString() } } }] } },
        sort: [{ last_seen: 'desc' }], _source: ['id', 'last_seen'],
      }, 1);
      id = found[0]?.id;
    }
    const entry = id ? batch.get(id) : undefined;
    if (entry?.created) {
      const inc = entry.created;
      inc.alert_count += 1;
      if (inc.alerts.length < MAX_ALERT_REFS) inc.alerts.push(ref);
      if (ts > inc.last_seen) inc.last_seen = ts;
      inc.rule_level = Math.max(inc.rule_level, ref.level);
    } else if (id) {
      const d = entry?.delta ?? { refs: [], n: 0, first: ts, last: ts, level: 0 };
      d.n += 1;
      if (d.refs.length < MAX_ALERT_REFS) d.refs.push(ref);
      if (ts > d.last) d.last = ts;
      if (ts < d.first) d.first = ts;
      d.level = Math.max(d.level, ref.level);
      batch.set(id, { delta: d });
    } else {
      const now = new Date().toISOString();
      const c = await this.clientOf({ id: a.agent?.id, name: a.agent?.name });
      const inc: Incident = {
        id: newId(), key,
        rule_id: String(a.rule?.id ?? ''), rule_description: String(a.rule?.description ?? ''), rule_level: ref.level,
        rule_groups: a.rule?.groups ?? [], mitre: a.rule?.mitre?.id ?? [],
        agent: { id: String(a.agent?.id ?? '000'), name: String(a.agent?.name ?? 'manager'), ip: a.agent?.ip },
        client: c?.name, entity,
        first_seen: ts, last_seen: ts, alert_count: 1, alerts: [ref], sample: a,
        status: 'queued', created_at: now, updated_at: now,
      };
      id = inc.id;
      batch.set(id, { created: inc });
    }
    const prev = this.openByKey.get(key);
    this.openByKey.set(key, { id, last: Math.max(prev?.id === id ? prev.last : 0, Date.parse(ts)) });
  }

  /**
   * Write one poll's grouping. Existing incidents get a scripted append (alert
   * refs / count / last_seen only), never a whole-document write, so an
   * investigation saving its verdict at the same moment is not overwritten.
   */
  private async flush(batch: Batch): Promise<void> {
    if (!batch.size) return;
    const now = new Date().toISOString();
    for (const [id, e] of batch) {
      if (e.created) {
        await this.store.put(INDEX.incidents, e.created, false);
        continue;
      }
      const d = e.delta!;
      await this.client.update({
        index: INDEX.incidents, id, retry_on_conflict: 5,
        body: {
          script: {
            lang: 'painless',
            source: `def s = ctx._source; s.alert_count += params.n;
              for (r in params.refs) { if (s.alerts.size() < params.max) { s.alerts.add(r); } }
              if (params.last.compareTo(s.last_seen) > 0) { s.last_seen = params.last; }
              if (params.first.compareTo(s.first_seen) < 0) { s.first_seen = params.first; }
              if (params.level > s.rule_level) { s.rule_level = params.level; }
              s.updated_at = params.now;`,
            params: { ...d, max: MAX_ALERT_REFS, now },
          },
        },
      } as any).catch((err: any) => this.logger.warn(`socblitzAnalyst: append to incident ${id}: ${err?.message ?? err}`));
    }
    await this.client.indices.refresh({ index: INDEX.incidents }).catch(() => undefined);
  }

  private prune() {
    const cutoff = Date.now() - 4 * OVERLAP_MS - this.settings.poll_seconds * 2000;
    for (const [k, t] of this.seen) if (t < cutoff) this.seen.delete(k);
    const wcut = Date.now() - this.settings.group_window_min * 60000 - OVERLAP_MS;
    for (const [k, v] of this.openByKey) if (v.last < wcut) this.openByKey.delete(k);
  }

  private async saveState() {
    await this.store.put(INDEX.settings, { id: 'state', checkpoint: this.checkpoint, updated_at: new Date().toISOString() } as any, false);
  }

  // ------------------------------------------------------------ budget

  private async spentToday(): Promise<number> {
    const day = new Date().toISOString().slice(0, 10);
    const a = await this.store.agg(INDEX.incidents, {
      query: { bool: { should: [{ range: { triaged_at: { gte: `${day}T00:00:00Z` } } }, { range: { 'investigation.started_at': { gte: `${day}T00:00:00Z` } } }], minimum_should_match: 1 } },
      aggs: { c: { sum: { field: 'usage.cost' } }, d: { sum: { field: 'investigation.usage.cost' } } },
    });
    return (a?.c?.value ?? 0) + (a?.d?.value ?? 0);
  }

  private async triagedLastHour(): Promise<number> {
    return this.store.count(INDEX.incidents, { bool: { filter: [{ range: { triaged_at: { gte: 'now-1h' } } }, { exists: { field: 'usage.model' } }] } });
  }

  /** undefined = may investigate; otherwise why not. `self` = slots the caller already holds. */
  private async overBudget(self = 0): Promise<string | undefined> {
    const s = this.settings;
    const hour = await this.triagedLastHour();
    if (hour + this.running.size - self >= s.max_triage_per_hour) return `hourly limit of ${s.max_triage_per_hour} investigations reached`;
    if (s.daily_budget_usd > 0) {
      const spent = await this.spentToday();
      if (spent >= s.daily_budget_usd) return `daily budget of $${s.daily_budget_usd} used ($${spent.toFixed(2)})`;
    }
    return undefined;
  }

  // ------------------------------------------------------------ work queue

  private async work(): Promise<void> {
    if (!this.started || !this.opts.scheduler) return;
    const s = this.settings;
    const free = s.concurrency - this.running.size;
    if (free <= 0) return;
    const queued = await this.store.search<Incident>(INDEX.incidents, { query: { term: { status: 'queued' } }, sort: [{ created_at: 'asc' }] }, 50);
    // queued too long (analyst off / over budget for a day): a person must look
    for (const q of queued.filter((x) => Date.now() - Date.parse(x.created_at) > QUEUE_EXPIRY_MS)) {
      await this.save({ ...q, status: 'skipped', note: 'Not investigated within 24 h (analyst disabled or over budget)' });
    }
    if (!s.enabled || !s.anthropic_api_key) return;
    let started = 0;
    for (const inc of queued) {
      if (started >= free) break;
      if (this.running.has(inc.id) || Date.now() - Date.parse(inc.created_at) > QUEUE_EXPIRY_MS) continue;
      // let a burst settle a little so the first investigation sees more than one alert
      if (Date.now() - Date.parse(inc.created_at) < 20000) continue;
      if (await this.byPrecedent(inc)) continue;
      const why = await this.overBudget();
      this.budgetNote = why;
      if (why) return;
      started++;
      this.running.add(inc.id);
      this.triage(inc.id, ACTOR).catch((e) => this.logger.warn(`socblitzAnalyst: triage ${inc.id}: ${e?.message ?? e}`)).finally(() => this.running.delete(inc.id));
    }
  }

  /** Handle a repeat without a model call. True when the incident was decided. */
  private async byPrecedent(inc: Incident): Promise<boolean> {
    const s = this.settings;
    if (!s.precedent_hours) return false;
    const since = new Date(Date.now() - s.precedent_hours * 3600e3).toISOString();
    const prev = await this.store.search<Incident>(INDEX.incidents, {
      query: { bool: { filter: [{ term: { key: inc.key } }, { range: { triaged_at: { gte: since } } }], must_not: [{ term: { id: inc.id } }] } },
      sort: [{ triaged_at: 'desc' }],
    }, 5);
    const last = prev.find((p) => p.feedback || p.verdict);
    if (!last) return false;
    const label = (last.feedback?.label ?? last.verdict?.classification) as Classification;
    const by: 'ai' | 'human' = last.feedback ? 'human' : 'ai';
    const base = { ...inc, precedent: { incident_id: last.id, by, label }, verdict: last.verdict, triaged_at: new Date().toISOString(), decided_by: by === 'human' ? last.feedback!.by : ACTOR };

    if (OK.includes(label) && (by === 'human' || (last.status === 'closed' && (last.verdict?.confidence ?? 0) >= s.close_confidence)) && inc.rule_level < s.never_close_level) {
      const note = `Same rule, agent and ${inc.entity?.type ?? 'entity'} as incident ${last.id}, ${by === 'human' ? `labelled ${label} by ${last.feedback!.by}` : `closed as ${label}`} — closed without a new investigation`;
      if (s.mode === 'shadow') { await this.save({ ...base, status: 'review', note: `[shadow] would close: ${note}` }); return true; }
      await this.save({ ...base, status: 'closed', note });
      await this.audit('closed', `AI analyst closed incident by precedent: ${inc.rule_description} on ${inc.agent.name}`, this.auditFields(base as Incident, { precedent: last.id }));
      return true;
    }
    if (BAD.includes(label) && last.status === 'escalated' && last.case?.id) {
      const open = await this.cm.findOpenByTag(this.caseTag(inc)).catch(() => undefined);
      if (!open) return false; // case was closed since: a fresh look is warranted
      const note = `Continuation of incident ${last.id} — ${inc.alert_count} more alert(s) added to open case ${open.case_number ?? open.id}`;
      if (s.mode === 'shadow') { await this.save({ ...base, status: 'review', note: `[shadow] would add to case: ${note}` }); return true; }
      const done = { ...base, status: 'escalated' as const, case: { ...open, reused: true }, note };
      await this.linkAlerts(done, open.id);
      await this.cm.comment(open.id, `**AI analyst:** ${inc.alert_count} more alert(s) for the same activity (${inc.first_seen} → ${inc.last_seen}). No new investigation; see incident ${last.id}.`, ACTOR).catch(() => undefined);
      await this.save(done);
      return true;
    }
    return false;
  }

  /**
   * Persist the fields decisions own. Alert grouping fields (alerts, count,
   * first/last seen, level) belong to the poller and are never written here.
   */
  private async save(inc: Incident): Promise<Incident> {
    inc.updated_at = new Date().toISOString();
    const doc: Record<string, any> = {};
    for (const k of DECISION_FIELDS) doc[k] = (inc as any)[k] ?? null;
    await this.client.update({ index: INDEX.incidents, id: inc.id, retry_on_conflict: 5, refresh: true, body: { doc } } as any);
    return inc;
  }

  /** Plain read (no refresh) — safe inside locked(). */
  private async rawIncident(id: string): Promise<Incident> {
    const inc = await this.store.get<Incident>(INDEX.incidents, id);
    if (!inc) throw httpError(404, `Incident ${id} not found`);
    return inc;
  }

  async getIncident(id: string): Promise<Incident> {
    const inc = await this.rawIncident(id);
    // actions left "running" by a restart: pick up the Workflows run's result
    if (inc.response?.some((a) => a.status === 'running') && !this.executing.has(id)) {
      const r = await this.responder.refresh(inc.response).catch(() => undefined);
      if (r?.changed) return this.locked(id, async () => {
        const cur = (await this.store.get<Incident>(INDEX.incidents, id)) ?? inc;
        const merged = (cur.response ?? []).map((a) => r.actions.find((x) => x.id === a.id && a.status === 'running') ?? a);
        return this.save({ ...cur, response: merged, response_pending: pendingOf(merged) });
      });
    }
    return inc;
  }

  private async recentAlerts(inc: Incident): Promise<any[]> {
    const refs = inc.alerts.slice(-10);
    if (refs.length < 2) return [];
    const r = await this.client.mget({ body: { docs: refs.map((x) => ({ _index: x.index, _id: x.id })) } } as any).catch(() => undefined);
    return ((r?.body as any)?.docs ?? []).filter((d: any) => d.found).map((d: any) => d._source);
  }

  /** Investigate one incident and act on the verdict. */
  async triage(id: string, actor: string): Promise<Incident> {
    let inc = await this.getIncident(id);
    const s = await this.effectiveSettings();
    if (!s.anthropic_api_key) throw httpError(400, 'No Anthropic API key configured');
    inc = await this.save({ ...inc, status: 'triaging', error: undefined, note: undefined });
    const client = inc.client ? this.clients.find((c) => c.name === inc.client) : await this.clientOf(inc.agent);
    const env: ToolEnv = {
      client: this.client, settings: s, alertsPattern: this.alertsPattern(), incident: inc,
      agents: () => this.agents(), clientOf: (a) => this.clientOf(a),
    };
    try {
      const r = await investigate({
        apiKey: s.anthropic_api_key, model: s.model, effort: s.effort, maxToolCalls: s.max_tool_calls, incident: inc, client,
        socContext: s.soc_context, recentAlerts: await this.recentAlerts(inc), env,
      });
      // alerts may have joined while the model was working
      const fresh = (await this.store.get<Incident>(INDEX.incidents, id)) ?? inc;
      inc = { ...fresh, client: client?.name ?? fresh.client, verdict: r.verdict, trace: r.trace, usage: r.usage, triaged_at: new Date().toISOString(), decided_by: actor === ACTOR ? ACTOR : `${ACTOR} (run by ${actor})` };
      const out = await this.act(inc, client);
      if (this.shouldInvestigate(out)) {
        const why = await this.overBudget(1);
        if (why) return this.save({ ...out, note: [out.note, `Deep investigation not started: ${why}`].filter(Boolean).join(' · ') });
        return this.deepInvestigate(out.id, ACTOR);
      }
      return out;
    } catch (e: any) {
      const fresh = (await this.store.get<Incident>(INDEX.incidents, id)) ?? inc;
      const refusal = e instanceof RefusalError;
      const msg = e?.status ? `Anthropic API ${e.status}: ${e.message}` : e?.message ?? String(e);
      const out = await this.save({
        ...fresh, status: 'review', error: msg, triaged_at: new Date().toISOString(),
        usage: e?.usage ?? fresh.usage, trace: e?.trace ?? fresh.trace,
        note: refusal ? 'The model declined to analyse this incident' : 'The investigation failed — triage manually or re-run',
      });
      await this.audit('error', `AI analyst could not triage ${inc.rule_description} on ${inc.agent.name}: ${msg}`, this.auditFields(out));
      if (e?.status === 401 || e?.status === 403) this.logger.error(`socblitzAnalyst: Anthropic rejected the API key (${e.status}) — fix it in AI Analyst › Settings`);
      return out;
    }
  }

  // ------------------------------------------------------------ act on a verdict

  private caseTag(inc: Incident) {
    return `ai-analyst:${inc.key}`.slice(0, 200);
  }

  private async act(inc: Incident, client?: Client): Promise<Incident> {
    const s = this.settings;
    const v = inc.verdict!;
    const pct = Math.round(v.confidence * 100);
    if (OK.includes(v.classification)) {
      const confident = v.confidence >= s.close_confidence;
      const tooSevere = inc.rule_level >= s.never_close_level;
      if (confident && !tooSevere) {
        if (s.mode === 'shadow') return this.save({ ...inc, status: 'review', note: `[shadow] would close as ${v.classification} (${pct}%)` });
        const out = await this.save({ ...inc, status: 'closed' });
        await this.audit('closed', `AI analyst closed as ${v.classification} (${pct}%): ${v.title}`, this.auditFields(out));
        return out;
      }
      const why = tooSevere ? `rule level ${inc.rule_level} is at or above the never-auto-close level ${s.never_close_level}` : `confidence ${pct}% is below the close threshold ${Math.round(s.close_confidence * 100)}%`;
      const out = await this.save({ ...inc, status: 'review', note: `Probably ${v.classification}, but ${why}` });
      await this.audit('review', `AI analyst needs a human: ${v.title}`, this.auditFields(out));
      return out;
    }
    // true positive / suspicious: never dropped — at minimum a case a person will see
    if (s.mode === 'shadow') return this.save({ ...inc, status: 'review', note: `[shadow] would open a case (${v.severity}) and email ${client?.name ?? 'nobody (no client mapped)'}` });
    return this.escalate(inc, client, ACTOR);
  }

  private async linkAlerts(inc: Incident, caseId: string) {
    const refs = inc.alerts.slice(0, 20);
    const r = await this.client.mget({ body: { docs: refs.map((x) => ({ _index: x.index, _id: x.id })) } } as any).catch(() => undefined);
    for (const d of ((r?.body as any)?.docs ?? []).filter((x: any) => x.found)) {
      const a = d._source;
      await this.cm.linkAlert(caseId, {
        alert_id: d._id, index: d._index, rule_id: Number(a.rule?.id), rule_description: a.rule?.description ?? '', rule_level: a.rule?.level ?? 0,
        rule_groups: a.rule?.groups ?? [], agent_id: a.agent?.id ?? '', agent_name: a.agent?.name ?? '', timestamp: a.timestamp, manager_name: a.manager?.name,
        full_log: a.full_log ? String(a.full_log).slice(0, 4000) : undefined,
      }, ACTOR).catch((e) => this.logger.debug(`socblitzAnalyst: link alert: ${e?.message ?? e}`));
    }
  }

  private report(inc: Incident): string {
    const v = inc.verdict!;
    const lines = [
      `## AI analyst triage — ${v.classification.replace('_', ' ')} (${Math.round(v.confidence * 100)}% confidence, ${v.severity})`,
      '', `**Summary.** ${v.summary}`, '', `**Reasoning.** ${v.reasoning}`,
      ...(v.recommended_actions.length ? ['', '**Recommended actions**', ...v.recommended_actions.map((a, i) => `${i + 1}. ${a}`)] : []),
      ...(v.mitre.length ? ['', `**MITRE ATT&CK:** ${v.mitre.join(', ')}`] : []),
      '', `**Incident:** rule ${inc.rule_id} "${inc.rule_description}" on ${inc.agent.name} — ${inc.alert_count} alert(s), ${inc.first_seen} → ${inc.last_seen}${inc.client ? ` — client ${inc.client}` : ''}`,
      ...(inc.trace?.length ? ['', `**Investigation:** ${inc.trace.map((t) => t.tool).join(' → ')}`] : []),
      ...(inc.usage ? [`_Model ${inc.usage.served_by ?? inc.usage.model}, ${inc.usage.turns} turns, ${(inc.usage.ms / 1000).toFixed(0)} s._`] : []),
    ];
    return lines.join('\n');
  }

  /** Open (or reuse) the case, attach evidence, email the client. */
  async escalate(inc: Incident, client: Client | undefined, actor: string): Promise<Incident> {
    const s = this.settings;
    const v = inc.verdict!;
    const tag = this.caseTag(inc);
    let out: Incident = { ...inc, status: 'escalated' };
    try {
      const ref = await this.cm.exclusive(tag, async () => {
        const open = await this.cm.findOpenByTag(tag);
        if (open) return { ...open, reused: true };
        return this.cm.create({
          title: v.title.slice(0, 200),
          description: `${v.summary}\n\n${v.client_summary ? `Client summary: ${v.client_summary}\n\n` : ''}Raised by the AI analyst from incident ${inc.id}.`,
          severity: v.severity, priority: CASE_PRIORITY[v.severity] ?? 'P3', category: v.category,
          tags: [tag, 'ai-analyst', `client:${client?.name ?? 'unmapped'}`, v.classification].map((t) => t.slice(0, 200)),
          assignee: s.case_assignee || undefined,
        }, actor);
      });
      out.case = ref;
      await this.cm.comment(ref.id, this.report(out), actor).catch((e) => this.logger.warn(`socblitzAnalyst: case comment: ${e?.message ?? e}`));
      for (const i of v.iocs) await this.cm.observable(ref.id, { ...i, description: `AI analyst, incident ${inc.id}` }, actor).catch(() => undefined);
      await this.linkAlerts(out, ref.id);
    } catch (e: any) {
      out = { ...out, status: 'review', error: `Could not open a case: ${e?.message ?? e}` };
    }
    out = await this.save(out);
    out = await this.notify(out, client);
    await this.audit('escalated', `AI analyst escalated (${v.classification}, ${v.severity}): ${v.title}`, this.auditFields(out));
    return out;
  }

  /** Email the client (or the fallback list) when the incident qualifies. */
  private async notify(inc: Incident, client: Client | undefined, force = false): Promise<Incident> {
    const s = this.settings;
    const v = inc.verdict!;
    const skip = async (reason: string) => this.save({ ...inc, email: { at: new Date().toISOString(), to: [], subject: '', ok: false, reason } });
    if (!s.email_enabled && !force) return skip('client email is turned off in settings');
    const to = client?.emails?.length ? client.emails : s.fallback_emails;
    if (!to.length) return skip(client ? `client ${client.name} has no email address` : 'agent is not mapped to a client and no fallback address is set');
    if (!force) {
      if (v.confidence < s.escalate_confidence) return skip(`confidence ${Math.round(v.confidence * 100)}% is below the email threshold ${Math.round(s.escalate_confidence * 100)}%`);
      const min = client?.min_email_severity ?? 'medium';
      if (severityRank(v.severity) < severityRank(min)) return skip(`severity ${v.severity} is below ${client?.name ?? 'the'} email minimum (${min})`);
      if (inc.case?.reused) {
        const already = await this.store.count(INDEX.incidents, { bool: { filter: [{ term: { 'case.id': inc.case.id } }, { term: { 'email.ok': true } }, { range: { 'email.at': { gte: 'now-24h' } } }], must_not: [{ term: { id: inc.id } }] } });
        if (already) return skip(`client already emailed about case ${inc.case.case_number ?? inc.case.id} in the last 24 h`);
      }
    }
    const mail = clientEmail(inc, v, client, s);
    const r = await this.cm.send({ to, cc: s.email_cc, ...mail }).catch((e: any) => ({ ok: false, error: e?.message ?? String(e) }));
    const out = await this.save({ ...inc, email: { at: new Date().toISOString(), to, subject: mail.subject, ok: r.ok, error: r.ok ? undefined : r.error } });
    if (out.case?.id) {
      await this.cm.comment(out.case.id, r.ok ? `**AI analyst:** client notified by email (${to.join(', ')}) — "${mail.subject}"` : `**AI analyst:** client email FAILED (${r.error}) — notify ${to.join(', ')} manually`, ACTOR).catch(() => undefined);
    }
    if (!r.ok) await this.audit('email_failed', `AI analyst could not email ${client?.name ?? to.join(', ')}: ${r.error}`, this.auditFields(out));
    return out;
  }

  // ------------------------------------------------------------ stage 2: investigation + response

  private shouldInvestigate(inc: Incident): boolean {
    const s = this.settings;
    if (!s.investigate_enabled || inc.status !== 'escalated' || !inc.verdict || inc.case?.reused) return false;
    return severityRank(inc.verdict.severity) >= severityRank(s.investigate_min_severity);
  }

  /** Run the deep investigation now (from triage, or a person's "Investigate in depth"). */
  async investigateNow(id: string, user: string): Promise<Incident> {
    const inc = await this.getIncident(id);
    if (inc.status === 'triaging' || this.running.has(id)) throw httpError(409, 'The AI is still triaging this incident');
    if (inc.investigation?.status === 'running') throw httpError(409, 'Already being investigated');
    if (!inc.verdict) throw httpError(409, 'Triage it first');
    this.running.add(id);
    try { return await this.deepInvestigate(id, user); } finally { this.running.delete(id); }
  }

  private async deepInvestigate(id: string, actor: string): Promise<Incident> {
    const s = await this.effectiveSettings();
    let inc = await this.getIncident(id);
    const started = new Date().toISOString();
    inc = await this.save({ ...inc, investigation: { status: 'running', started_at: started, started_by: actor } });
    const client = inc.client ? this.clients.find((c) => c.name === inc.client) : await this.clientOf(inc.agent);
    const env: ToolEnv = {
      client: this.client, settings: s, alertsPattern: this.alertsPattern(), incident: inc,
      agents: () => this.agents(), clientOf: (a) => this.clientOf(a),
    };
    const model = s.investigate_model || s.model;
    try {
      const r = await investigateDeep({
        apiKey: s.anthropic_api_key, model, effort: s.effort, maxToolCalls: s.investigate_max_tool_calls, incident: inc, client,
        socContext: s.soc_context, recentAlerts: await this.recentAlerts(inc), env,
      });
      const evidence = [JSON.stringify(inc.sample ?? {}), JSON.stringify(inc.verdict ?? {}), inc.agent.name, inc.entity?.value ?? '', ...r.trace.map((t) => t.output)].join('\n').toLowerCase();
      const agents = await this.agents().catch(() => [] as ManagerAgent[]);
      const actions = this.settings.response_mode === 'off' ? [] : await validatePlan(r.plan, { incident: inc, client, evidence, agents, clientOf: (a) => this.clientOf(a) });
      const fresh = (await this.store.get<Incident>(INDEX.incidents, id)) ?? inc;
      const done: Incident = {
        ...fresh,
        investigation: { ...r.report, status: 'done', started_at: started, finished_at: new Date().toISOString(), started_by: actor, trace: r.trace, usage: r.usage },
        response: [...(fresh.response ?? []).filter((a) => a.status !== 'proposed'), ...actions],
      };
      done.response_pending = pendingOf(done.response);
      inc = await this.save(done);
      if (inc.case?.id) await this.cm.comment(inc.case.id, this.investigationReport(inc), ACTOR).catch((e) => this.logger.warn(`socblitzAnalyst: investigation comment: ${e?.message ?? e}`));
      await this.audit('investigated', `AI analyst investigated (${inc.investigation!.attack_status}): ${inc.verdict?.title ?? inc.rule_description} — ${actions.filter((a) => a.status === 'proposed').length} action(s) proposed`, this.auditFields(inc, { attack_status: inc.investigation!.attack_status, proposed: inc.response_pending, blocked: actions.filter((a) => a.status === 'blocked').length }));
      if (inc.response_pending) await this.audit('response_proposed', `AI analyst proposes ${actions.filter((a) => a.status === 'proposed').map((a) => this.describe(a)).join('; ')} — approval needed`, this.auditFields(inc));
      // low-risk actions on their own, only in active mode
      if (this.settings.response_mode === 'auto_low_risk' && this.settings.mode === 'active') {
        for (const a of actions.filter((x) => autoEligible(x, inc))) {
          inc = await this.decideResponse(id, a.id, 'approved', 'auto: low-risk action (response mode auto_low_risk)', ACTOR, true);
        }
      }
      return inc;
    } catch (e: any) {
      const fresh = (await this.store.get<Incident>(INDEX.incidents, id)) ?? inc;
      const msg = e?.status ? `Anthropic API ${e.status}: ${e.message}` : e?.message ?? String(e);
      const out = await this.save({ ...fresh, investigation: { status: 'failed', started_at: started, finished_at: new Date().toISOString(), started_by: actor, error: msg, trace: e?.trace, usage: e?.usage } });
      await this.audit('error', `AI analyst deep investigation failed for ${inc.rule_description} on ${inc.agent.name}: ${msg}`, this.auditFields(out));
      return out;
    }
  }

  private describe(a: ResponseAction): string {
    const what = a.type === 'block_ip' ? `block ${a.ip} on ${a.agent?.name}` : a.type === 'disable_account' ? `disable ${a.user} on ${a.agent?.name}` : `${RESPONSE_LABEL[a.type].toLowerCase()} ${a.agent?.name}`;
    const dur = a.duration_s ? ` for ${a.duration_s >= 3600 ? `${Math.round(a.duration_s / 3600)} h` : `${Math.round(a.duration_s / 60)} min`}` : '';
    return `${what}${(a.type === 'block_ip' || a.type === 'disable_account') ? dur || ' permanently' : ''}`;
  }

  /**
   * A person (or auto mode) approves / rejects one proposed action. Approval
   * returns at once with the action `running`; the Workflows run finishes in
   * the background and its result is saved on the incident and the case.
   */
  async decideResponse(id: string, actionId: string, decision: 'approved' | 'rejected', comment: string, user: string, auto = false): Promise<Incident> {
    const s = this.settings;
    const { inc, action } = await this.locked(id, async () => {
      const cur = await this.rawIncident(id);
      const a = (cur.response ?? []).find((x) => x.id === actionId);
      if (!a) throw httpError(404, `Action ${actionId} not found`);
      if (a.status !== 'proposed') throw httpError(409, `This action is already ${a.status}`);
      if (decision === 'approved' && !this.responder.available().ok) throw httpError(503, this.responder.available().error!);
      const next: ResponseAction = { ...a, status: decision === 'approved' ? 'running' : 'rejected', decided_by: user, decided_at: new Date().toISOString(), comment: comment || undefined, auto: auto || undefined };
      const response = cur.response!.map((x) => (x.id === actionId ? next : x));
      return { inc: await this.save({ ...cur, response, response_pending: pendingOf(response) }), action: next };
    });
    const what = this.describe(action);
    if (decision === 'rejected') {
      await this.audit('response_rejected', `${user} rejected AI analyst action: ${what}${comment ? ` — ${comment}` : ''}`, this.auditFields(inc, { action: action.type, by: user }), true);
      if (inc.case?.id) await this.cm.comment(inc.case.id, `**${user}** rejected the proposed action: ${what}${comment ? ` — ${comment}` : ''}`, user).catch(() => undefined);
      return inc;
    }
    await this.audit('response_approved', `${auto ? 'Auto-approved' : `${user} approved`} AI analyst action: ${what} (${s.response_containment})`, this.auditFields(inc, { action: action.type, by: user, auto }), true);
    this.executing.add(id);
    const finish = this.responder.execute(action, inc, s, auto ? ACTOR : user)
      .catch((e: any) => ({ ...action, status: 'failed' as const, detail: e?.message ?? String(e) }))
      .then((res) => this.locked(id, async () => {
        const cur = await this.rawIncident(id);
        const response = (cur.response ?? []).map((x) => (x.id === actionId ? res : x));
        const out = await this.save({ ...cur, response, response_pending: pendingOf(response) });
        const ok = res.status === 'done' || res.status === 'simulated';
        if (out.case?.id) {
          await this.cm.comment(out.case.id, `**AI analyst response** (${auto ? 'auto, low risk' : `approved by ${user}`}): ${what} → **${res.status}**${res.detail ? ` — ${res.detail}` : ''}${res.run_id ? ` (Workflows run ${res.run_id})` : ''}`, ACTOR).catch(() => undefined);
        }
        await this.audit(ok ? 'response_executed' : 'response_failed', `AI analyst action ${res.status}: ${what}${res.detail ? ` — ${res.detail}` : ''}`, this.auditFields(out, { action: action.type, result: res.status, containment: s.response_containment }), true);
        return out;
      }))
      .finally(() => this.executing.delete(id));
    finish.catch((e) => this.logger.warn(`socblitzAnalyst: response ${actionId}: ${e?.message ?? e}`));
    // auto mode runs actions one after another so the second sees the first's result
    return auto ? finish : inc;
  }

  private investigationReport(inc: Incident): string {
    const d = inc.investigation!;
    const sig = (x: string) => (x === 'context' || x === 'other' ? '' : ` _(${x.replace('_', ' ')})_`);
    const lines = [
      `## AI analyst investigation — attack ${d.attack_status} (${Math.round((d.confidence ?? 0) * 100)}% confidence)`,
      '', `**What happened.** ${d.narrative}`, '', `**Root cause.** ${d.root_cause}`, '', `**Impact.** ${d.impact}`,
      ...(d.timeline?.length ? ['', '**Timeline**', ...d.timeline.map((t) => `- \`${t.ts}\` ${t.host}: ${t.event}${sig(t.significance)}`)] : []),
      ...(d.scope ? ['', `**Scope.** Hosts: ${d.scope.hosts.join(', ') || '—'} · Users: ${d.scope.users.join(', ') || '—'} · IPs: ${d.scope.ips.join(', ') || '—'}`] : []),
      ...(d.mitre?.length ? [`**MITRE ATT&CK:** ${d.mitre.join(', ')}`] : []),
      ...(d.open_questions?.length ? ['', '**Still to check**', ...d.open_questions.map((q) => `- ${q}`)] : []),
      ...((inc.response ?? []).length ? ['', '**Proposed containment** (approve in AI Analyst › incident)', ...(inc.response ?? []).map((a) => `- ${this.describe(a)} — risk ${a.risk}, **${a.status}**${a.detail ? ` (${a.detail})` : ''}: ${a.reason}`)] : []),
      ...(d.usage ? ['', `_Model ${d.usage.served_by ?? d.usage.model}, ${d.trace?.length ?? 0} tool calls, ${(d.usage.ms / 1000).toFixed(0)} s, $${d.usage.cost.toFixed(3)}._`] : []),
    ];
    return lines.join('\n');
  }

  // ------------------------------------------------------------ human actions

  /** A person labels the incident; disagreeing with a close escalates it, disagreeing with an escalation closes it. */
  async feedback(id: string, label: Classification, comment: string, user: string): Promise<Incident> {
    let inc = await this.getIncident(id);
    if (inc.status === 'triaging') throw httpError(409, 'The AI is still investigating this incident');
    inc.feedback = { label, by: user, at: new Date().toISOString(), comment: comment || undefined };
    const agreed = inc.verdict?.classification === label;
    await this.audit('feedback', `${user} labelled AI analyst incident ${agreed ? 'correct' : `as ${label} (AI said ${inc.verdict?.classification ?? 'nothing'})`}: ${inc.verdict?.title ?? inc.rule_description}`, this.auditFields(inc, { label, by: user, agreed }), true);
    if (OK.includes(label) && pendingOf(inc.response)) {
      inc.response = inc.response!.map((a) => (a.status === 'proposed' ? { ...a, status: 'rejected', decided_by: user, decided_at: inc.feedback!.at, detail: `incident labelled ${label}` } : a));
      inc.response_pending = 0;
    }
    if (OK.includes(label) && inc.status !== 'closed') {
      if (inc.case?.id) await this.cm.comment(inc.case.id, `**${user}** marked the AI analyst incident ${inc.id} as ${label}${comment ? `: ${comment}` : ''}. The case was left open for you to resolve.`, user).catch(() => undefined);
      return this.save({ ...inc, status: 'closed', decided_by: user });
    }
    if (BAD.includes(label) && inc.status !== 'escalated') {
      const base: Incident = inc.verdict
        ? { ...inc, verdict: { ...inc.verdict, classification: label }, decided_by: user }
        : { ...inc, decided_by: user, verdict: {
          classification: label, confidence: 1, severity: inc.rule_level >= 12 ? 'high' : 'medium', category: 'other',
          title: `${inc.rule_description} on ${inc.agent.name}`, summary: comment || inc.rule_description, reasoning: `Escalated by ${user}.`,
          client_summary: '', recommended_actions: [], iocs: [], mitre: inc.mitre,
        } };
      const client = inc.client ? this.clients.find((c) => c.name === inc.client) : await this.clientOf(inc.agent);
      return this.escalate(base, client, user);
    }
    return this.save(inc);
  }

  async retriage(id: string, user: string): Promise<Incident> {
    const inc = await this.getIncident(id);
    if (inc.status === 'triaging' || this.running.has(id)) throw httpError(409, 'Already being investigated');
    this.running.add(id);
    try { return await this.triage(id, user); } finally { this.running.delete(id); }
  }

  async resendEmail(id: string): Promise<Incident> {
    const inc = await this.getIncident(id);
    if (!inc.verdict || inc.status !== 'escalated') throw httpError(409, 'Only escalated incidents are emailed');
    const client = inc.client ? this.clients.find((c) => c.name === inc.client) : await this.clientOf(inc.agent);
    return this.notify(inc, client, true);
  }

  emailPreview(inc: Incident) {
    if (!inc.verdict) throw httpError(409, 'No verdict yet');
    const client = this.clients.find((c) => c.name === inc.client);
    return { to: client?.emails?.length ? client.emails : this.settings.fallback_emails, cc: this.settings.email_cc, ...clientEmail(inc, inc.verdict, client, this.settings) };
  }

  async testEmail(to: string, user: string) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) throw httpError(400, 'Not an email address');
    const now = new Date().toISOString();
    const demo: Incident = {
      id: 'TEST', key: 'test', rule_id: '0', rule_description: 'Test', rule_level: 10, rule_groups: [], mitre: [], agent: { id: '000', name: 'example-server', ip: '10.0.0.10' },
      first_seen: now, last_seen: now, alert_count: 1, alerts: [], sample: {}, status: 'escalated', created_at: now, updated_at: now,
    };
    const v = {
      classification: 'suspicious', confidence: 0.8, severity: 'medium', category: 'other', title: 'Test message from the SocBlitz AI analyst',
      summary: '', reasoning: '', client_summary: `This is a test of incident notifications, sent by ${user}. No action is needed.`, recommended_actions: [], iocs: [], mitre: [],
    } as any;
    const mail = clientEmail(demo, v, undefined, this.settings);
    return this.cm.send({ to: [to], ...mail });
  }

  // ------------------------------------------------------------ audit

  private auditFields(inc: Incident, extra: Record<string, any> = {}) {
    return {
      incident_id: inc.id, rule_id: inc.rule_id, agent: inc.agent.name, client: inc.client, alerts: inc.alert_count, status: inc.status,
      classification: inc.verdict?.classification, confidence: inc.verdict ? Math.round(inc.verdict.confidence * 100) : undefined,
      severity: inc.verdict?.severity, case: inc.case?.case_number, email: inc.email ? (inc.email.ok ? 'sent' : inc.email.reason ? 'skipped' : 'failed') : undefined,
      mode: this.settings.mode, ...extra,
    };
  }

  async audit(kind: string, message: string, extra: Record<string, any> = {}, force = false): Promise<void> {
    if (!this.settings.forward_events && !force) return;
    try {
      await this.manager.ingestEvents([JSON.stringify({ socblitz_analyst: { kind, message, ...extra } })]);
    } catch (e: any) {
      this.logger.debug(`socblitzAnalyst: audit event not sent: ${e?.message ?? e}`);
    }
  }

  // ------------------------------------------------------------ queries for the UI

  async listIncidents(q: { status?: string; classification?: string; client?: string; search?: string; pending?: boolean; size: number; from: number }) {
    const filter: any[] = [];
    if (q.pending) filter.push({ range: { response_pending: { gt: 0 } } });
    if (q.status) filter.push({ terms: { status: q.status.split(',') } });
    if (q.classification) filter.push({ terms: { 'verdict.classification': q.classification.split(',') } });
    if (q.client) filter.push({ term: { client: q.client } });
    if (q.search) filter.push({ simple_query_string: { query: q.search, fields: ['rule_description', 'verdict.title', 'agent.name', 'entity.value', 'rule_id', 'client', 'case.case_number'], default_operator: 'and' } });
    return this.store.page<Incident>(INDEX.incidents, {
      query: { bool: { filter } }, sort: [{ last_seen: 'desc' }], _source: { excludes: ['sample', 'trace', 'alerts', 'investigation.trace'] },
    }, q.size, q.from);
  }

  async status(): Promise<EngineStatus> {
    const [queue, hour, spend, smtp] = await Promise.all([
      this.store.count(INDEX.incidents, { term: { status: 'queued' } }), this.triagedLastHour(), this.spentToday(), this.cm.smtpStatus(),
    ]);
    return {
      started: this.started, scheduler: this.opts.scheduler, enabled: this.settings.enabled, mode: this.settings.mode,
      configured: !!this.settings.anthropic_api_key, checkpoint: this.checkpoint, last_poll_at: this.lastPollAt,
      last_poll_error: this.lastPollError ?? this.budgetNote, alerts_pattern: this.alertsPattern(), queue, running: this.running.size,
      triaged_last_hour: hour, spend_today: spend, manager: this.manager.available(), cases: this.cm.status(), smtp, workflows: this.responder.available(),
    };
  }

  async overview(): Promise<Overview> {
    const d1 = 'now-24h';
    const d7 = new Date(Date.now() - 7 * 86400e3).toISOString();
    const aggs = await this.store.agg(INDEX.incidents, {
      query: { range: { created_at: { gte: d7 } } },
      aggs: {
        d1: {
          filter: { range: { created_at: { gte: d1 } } },
          aggs: {
            alerts: { sum: { field: 'alert_count' } }, closed: { filter: { term: { status: 'closed' } } }, escalated: { filter: { term: { status: 'escalated' } } },
            emails: { filter: { term: { 'email.ok': true } } }, precedent: { filter: { exists: { field: 'precedent.incident_id' } } }, cost: { sum: { field: 'usage.cost' } },
            icost: { sum: { field: 'investigation.usage.cost' } }, investigated: { filter: { term: { 'investigation.status': 'done' } } },
          },
        },
        cost: { sum: { field: 'usage.cost' } },
        icost: { sum: { field: 'investigation.usage.cost' } },
        handled: { filter: { terms: { status: ['closed', 'escalated'] } } },
        feedback: { filter: { exists: { field: 'feedback.label' } }, aggs: { agreed: { filter: { script: { script: { source: "doc['feedback.label'].size() > 0 && doc['verdict.classification'].size() > 0 && doc['feedback.label'].value == doc['verdict.classification'].value", lang: 'painless' } } } } } },
        per_day: {
          date_histogram: { field: 'created_at', calendar_interval: 'day', min_doc_count: 0, extended_bounds: { min: d7.slice(0, 10), max: new Date().toISOString().slice(0, 10) } },
          aggs: { closed: { filter: { term: { status: 'closed' } } }, escalated: { filter: { term: { status: 'escalated' } } }, review: { filter: { terms: { status: ['review', 'skipped'] } } } },
        },
        by_rule: {
          terms: { field: 'rule_id', size: 10 },
          aggs: { d: { terms: { field: 'rule_description.keyword', size: 1 } }, closed: { filter: { term: { status: 'closed' } } }, escalated: { filter: { term: { status: 'escalated' } } } },
        },
      },
    });
    const [review, queued, pending, executed] = await Promise.all([
      this.store.count(INDEX.incidents, { term: { status: 'review' } }),
      this.store.count(INDEX.incidents, { terms: { status: ['queued', 'triaging'] } }),
      this.store.agg(INDEX.incidents, { query: { range: { response_pending: { gt: 0 } } }, aggs: { n: { sum: { field: 'response_pending' } } } }),
      this.store.search<Incident>(INDEX.incidents, { query: { bool: { filter: [{ exists: { field: 'investigation.status' } }, { range: { updated_at: { gte: 'now-24h' } } }] } }, _source: ['response'] }, 1000),
    ]);
    const dayAgo = new Date(Date.now() - 86400e3).toISOString();
    const executed24 = executed.reduce((n, i) => n + (i.response ?? []).filter((a) => (a.status === 'done' || a.status === 'simulated') && (a.executed_at ?? '') >= dayAgo).length, 0);
    const recent = await this.store.search<Incident>(INDEX.incidents, { query: { exists: { field: 'triaged_at' } }, sort: [{ triaged_at: 'desc' }], _source: { excludes: ['sample', 'trace', 'alerts', 'investigation.trace'] } }, 12);
    const fb = aggs.feedback;
    return {
      incidents_24h: aggs.d1?.doc_count ?? 0,
      alerts_24h: aggs.d1?.alerts?.value ?? 0,
      closed_24h: aggs.d1?.closed?.doc_count ?? 0,
      escalated_24h: aggs.d1?.escalated?.doc_count ?? 0,
      review, queued,
      emails_24h: aggs.d1?.emails?.doc_count ?? 0,
      precedent_24h: aggs.d1?.precedent?.doc_count ?? 0,
      cost_24h: (aggs.d1?.cost?.value ?? 0) + (aggs.d1?.icost?.value ?? 0),
      cost_7d: (aggs.cost?.value ?? 0) + (aggs.icost?.value ?? 0),
      investigations_24h: aggs.d1?.investigated?.doc_count ?? 0,
      response_pending: pending?.n?.value ?? 0,
      response_executed_24h: executed24,
      minutes_saved_7d: (aggs.handled?.doc_count ?? 0) * MANUAL_MINUTES_PER_INCIDENT,
      agreement: fb?.doc_count ? { reviewed: fb.doc_count, agreed: fb.agreed?.doc_count ?? 0 } : undefined,
      per_day: (aggs.per_day?.buckets ?? []).map((b: any) => ({ day: b.key_as_string?.slice(0, 10) ?? '', closed: b.closed?.doc_count ?? 0, escalated: b.escalated?.doc_count ?? 0, review: b.review?.doc_count ?? 0 })),
      by_rule: (aggs.by_rule?.buckets ?? []).map((b: any) => ({ rule_id: b.key, description: b.d?.buckets?.[0]?.key ?? '', incidents: b.doc_count, closed: b.closed?.doc_count ?? 0, escalated: b.escalated?.doc_count ?? 0 })),
      recent,
    };
  }
}
