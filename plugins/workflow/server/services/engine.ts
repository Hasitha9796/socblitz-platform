/*
 * The workflow engine: owns settings and workflows, polls the alerts index
 * for alerts that match an enabled workflow's trigger, starts runs, resumes
 * paused runs (waits / approvals / timeouts), and keeps the safety rails
 * (kill switch, per-workflow run cap, hourly live-containment budget).
 *
 * Trigger matching is done by the indexer: one bool/should with a NAMED
 * query per enabled workflow, so every hit carries matched_queries = the
 * workflows it triggers. The poll re-reads a 2-minute overlap behind the
 * checkpoint (filebeat indexes with a few seconds' lag) and de-duplicates by
 * alert _id, so a late-indexed alert is not missed and none runs twice.
 */
import * as fs from 'fs';
import * as yaml from 'js-yaml';
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import {
  AlertSample, DEFAULT_SETTINGS, EngineStatus, Overview, Run, RUN_FINAL, SECRET_MASK, SECRET_SETTINGS, Step, TEMPLATES, validateWorkflow, Workflow,
  WorkflowInput, WorkflowSettings,
} from '../../common';
import type { ForensicsContract } from '../types';
import type { ExecEnv } from './actions';
import { Executor } from './executor';
import { CaseBackend } from './integrations';
import { ManagerAgent, ManagerApi } from './manager';
import { renderText } from './template';
import { INDEX, newId, Store } from './store';

interface EngineState { id: 'state'; checkpoint?: string; updated_at?: string }
export interface EngineOptions { scheduler: boolean; wazuhAppConfigPath: string; caseServicePath: string }

const OVERLAP_MS = 120000;
const BATCH = 500;

export class Engine {
  readonly store: Store;
  readonly executor: Executor;
  readonly cases: CaseBackend;
  private settings: WorkflowSettings = { ...DEFAULT_SETTINGS };
  private workflows: Workflow[] = [];
  private checkpoint?: string;
  private lastPollAt?: string;
  private lastPollError?: string;
  private pollTimer?: NodeJS.Timeout;
  private tickTimer?: NodeJS.Timeout;
  private polling = false;
  private started = false;
  private readonly seen = new Map<string, number>(); // alert _id|workflow -> ms
  private readonly liveActions: number[] = [];
  private agentCache?: { at: number; agents: ManagerAgent[] };
  private capWarned = new Map<string, number>();

  constructor(
    readonly client: OpenSearchClient,
    readonly manager: ManagerApi,
    readonly forensics: ForensicsContract | undefined,
    readonly logger: Logger,
    readonly opts: EngineOptions
  ) {
    this.store = new Store(client, logger);
    this.cases = new CaseBackend(client, opts.caseServicePath, logger);
    this.executor = new Executor({
      store: this.store,
      logger,
      env: (run) => this.env(run),
      onFinished: async (run) => {
        if (run.status === 'failed') await this.audit(run, 'run_failed', `Run of "${run.workflow_name}" failed: ${run.error ?? ''}`);
        else if (run.trigger.kind !== 'test') await this.audit(run, 'run_completed', `Run of "${run.workflow_name}" finished: ${run.outcome}`, { outcome: run.outcome });
      },
    });
  }

  // ------------------------------------------------------------ lifecycle

  async start(): Promise<void> {
    await this.store.ensureIndices();
    await this.loadSettings();
    await this.reloadWorkflows();
    const state = await this.store.get<EngineState>(INDEX.settings, 'state');
    this.checkpoint = state?.checkpoint ?? new Date().toISOString();
    // seed de-duplication with what already ran inside the overlap window
    const recent = await this.store.search<Run>(INDEX.runs, { query: { range: { started_at: { gte: new Date(Date.parse(this.checkpoint) - 2 * OVERLAP_MS).toISOString() } } }, _source: ['trigger', 'workflow_id'] }, 5000);
    for (const r of recent) if (r.trigger?.alert_id) this.seen.set(`${r.trigger.alert_id}|${r.workflow_id}`, Date.now());
    // runs interrupted mid-step by a restart: fail them rather than replaying a half-done containment
    const stuck = await this.store.search<Run>(INDEX.runs, { query: { term: { status: 'running' } } }, 1000);
    for (const r of stuck) {
      r.status = 'failed';
      r.error = 'Interrupted by a dashboard restart while a step was executing — check the last step and re-run if needed.';
      r.finished_at = r.updated_at = new Date().toISOString();
      await this.store.put(INDEX.runs, r);
    }
    this.started = true;
    if (this.opts.scheduler) {
      this.schedulePoll(5000);
      this.tickTimer = setInterval(() => this.tick().catch((e) => this.logger.warn(`socblitzWorkflow: tick: ${e?.message ?? e}`)), 5000);
    }
    this.logger.info(`socblitzWorkflow: engine started (${this.workflows.filter((w) => w.enabled).length} workflows enabled, checkpoint ${this.checkpoint})`);
  }

  stop() {
    if (this.pollTimer) clearTimeout(this.pollTimer);
    if (this.tickTimer) clearInterval(this.tickTimer);
  }

  private schedulePoll(ms: number) {
    if (this.pollTimer) clearTimeout(this.pollTimer);
    this.pollTimer = setTimeout(async () => {
      try { await this.poll(); } catch (e: any) { this.lastPollError = e?.message ?? String(e); this.logger.warn(`socblitzWorkflow: poll failed: ${this.lastPollError}`); }
      this.schedulePoll(Math.max(5, this.settings.poll_seconds) * 1000);
    }, ms);
  }

  // ------------------------------------------------------------ settings

  alertsPattern(): string {
    if (this.settings.alerts_pattern) return this.settings.alerts_pattern;
    try {
      const doc = yaml.load(fs.readFileSync(this.opts.wazuhAppConfigPath, 'utf8')) as any;
      if (doc?.pattern) return String(doc.pattern);
    } catch { /* default below */ }
    return 'wazuh-alerts-*';
  }

  private async loadSettings() {
    const s = await this.store.get<WorkflowSettings>(INDEX.settings, 'settings');
    this.settings = { ...DEFAULT_SETTINGS, ...(s ?? {}), id: 'settings' };
  }

  getSettings(masked = true): WorkflowSettings {
    const s = { ...this.settings };
    if (masked) for (const k of SECRET_SETTINGS) if (s[k]) (s as any)[k] = SECRET_MASK;
    return s;
  }

  async saveSettings(input: Partial<WorkflowSettings>, user: string): Promise<WorkflowSettings> {
    const next: WorkflowSettings = { ...this.settings, ...input, id: 'settings', updated_at: new Date().toISOString(), updated_by: user };
    for (const k of SECRET_SETTINGS) if ((input as any)[k] === SECRET_MASK) (next as any)[k] = (this.settings as any)[k];
    next.poll_seconds = Math.max(5, Math.min(300, Number(next.poll_seconds) || 15));
    next.max_runs_per_hour = Math.max(1, Number(next.max_runs_per_hour) || 60);
    next.max_live_actions_per_hour = Math.max(0, Number(next.max_live_actions_per_hour) || 0);
    const pausedChanged = next.paused !== this.settings.paused;
    await this.store.put(INDEX.settings, next);
    this.settings = next;
    if (pausedChanged) await this.audit(undefined, 'kill_switch', `Workflow automation ${next.paused ? 'PAUSED' : 'resumed'} by ${user}`);
    return this.getSettings();
  }

  // ------------------------------------------------------------ workflows

  async reloadWorkflows() {
    this.workflows = await this.store.search<Workflow>(INDEX.workflows, { query: { match_all: {} }, sort: [{ updated_at: 'desc' }] }, 1000);
  }

  listWorkflows(): Workflow[] { return this.workflows; }
  getWorkflow(id: string): Workflow | undefined { return this.workflows.find((w) => w.id === id); }

  async saveWorkflow(id: string | undefined, input: WorkflowInput, user: string): Promise<Workflow> {
    const errs = validateWorkflow(input);
    if (errs.length) throw Object.assign(new Error(errs.join('; ')), { statusCode: 400 });
    const now = new Date().toISOString();
    const prev = id ? this.getWorkflow(id) : undefined;
    if (id && !prev) throw Object.assign(new Error(`Workflow ${id} not found`), { statusCode: 404 });
    const wf: Workflow = {
      ...(prev ?? { id: newId(), created_at: now, created_by: user, version: 0, runs_total: 0 }),
      ...input,
      trigger: { ...input.trigger },
      tags: input.tags ?? [],
      version: (prev?.version ?? 0) + 1,
      updated_at: now,
      updated_by: user,
    } as Workflow;
    await this.store.put(INDEX.workflows, wf);
    await this.reloadWorkflows();
    const what = !prev ? 'created' : prev.enabled !== wf.enabled ? (wf.enabled ? 'enabled' : 'disabled') : prev.containment !== wf.containment ? `switched to ${wf.containment.toUpperCase()} containment` : 'edited';
    await this.audit(undefined, 'workflow_change', `Workflow "${wf.name}" ${what} by ${user}`, { workflow: wf.name, workflow_id: wf.id, containment: wf.containment, enabled: wf.enabled });
    return wf;
  }

  async deleteWorkflow(id: string, user: string) {
    const wf = this.getWorkflow(id);
    await this.store.delete(INDEX.workflows, id);
    await this.reloadWorkflows();
    if (wf) await this.audit(undefined, 'workflow_change', `Workflow "${wf.name}" deleted by ${user}`, { workflow: wf.name, workflow_id: id });
  }

  async fromTemplate(templateId: string, user: string): Promise<Workflow> {
    const t = TEMPLATES.find((x) => x.id === templateId);
    if (!t) throw Object.assign(new Error(`Unknown template ${templateId}`), { statusCode: 404 });
    const taken = new Set(this.workflows.map((w) => w.name));
    let name = t.workflow.name;
    for (let i = 2; taken.has(name); i++) name = `${t.workflow.name} (${i})`;
    return this.saveWorkflow(undefined, { ...JSON.parse(JSON.stringify(t.workflow)), name, enabled: false, containment: 'simulate' }, user);
  }

  // ------------------------------------------------------------ triggering

  private triggerClause(wf: Workflow): any {
    const t = wf.trigger;
    const filter: any[] = [];
    if (t.rule_ids?.length) filter.push({ terms: { 'rule.id': t.rule_ids.map(String) } });
    if (t.groups?.length) filter.push({ terms: { 'rule.groups': t.groups } });
    if (t.min_level) filter.push({ range: { 'rule.level': { gte: t.min_level } } });
    if (t.query?.trim()) filter.push({ query_string: { query: t.query, analyze_wildcard: true, default_operator: 'AND' } });
    if (!filter.length) filter.push({ range: { 'rule.level': { gte: 12 } } }); // a trigger with nothing set never means "every alert"
    // never trigger on our own audit events
    return { bool: { filter, must_not: [{ exists: { field: 'data.socblitz_workflow' } }], _name: wf.id } };
  }

  private async poll(): Promise<void> {
    if (!this.started || this.polling) return;
    this.polling = true;
    try {
      this.lastPollAt = new Date().toISOString();
      if (this.settings.paused) { this.lastPollError = undefined; return; }
      const active = this.workflows.filter((w) => w.enabled);
      const pollStart = new Date().toISOString();
      if (!active.length) {
        this.checkpoint = pollStart;
        await this.saveState();
        this.lastPollError = undefined;
        return;
      }
      const from = new Date(Date.parse(this.checkpoint ?? pollStart) - OVERLAP_MS).toISOString();
      let searchAfter: any[] | undefined;
      let maxTs = this.checkpoint;
      for (let page = 0; page < 10; page++) {
        const r = await this.client.search({
          index: this.alertsPattern(), size: BATCH, ignore_unavailable: true,
          body: {
            query: { bool: { filter: [{ range: { timestamp: { gt: from } } }], should: active.map((w) => this.triggerClause(w)), minimum_should_match: 1 } },
            sort: [{ timestamp: 'asc' }, { _id: 'asc' }],
            ...(searchAfter ? { search_after: searchAfter } : {}),
          },
        } as any);
        const hits: any[] = (r.body as any)?.hits?.hits ?? [];
        for (const h of hits) {
          // Wazuh writes +0000 (no colon); normalise so Date.parse and string compares agree
          const raw = h._source?.timestamp;
          const ts = raw ? new Date(String(raw).replace(/([+-]\d{2})(\d{2})$/, '$1:$2')).toISOString() : undefined;
          if (ts && (!maxTs || ts > maxTs)) maxTs = ts;
          for (const wfId of h.matched_queries ?? []) {
            const key = `${h._id}|${wfId}`;
            if (this.seen.has(key)) continue;
            this.seen.set(key, Date.now());
            const wf = active.find((w) => w.id === wfId);
            if (wf) await this.maybeStart(wf, h).catch((e) => this.logger.warn(`socblitzWorkflow: start ${wf.name}: ${e?.message ?? e}`));
          }
        }
        if (hits.length < BATCH) break;
        searchAfter = hits[hits.length - 1].sort;
      }
      // advance to what we actually saw, but never past the poll start
      if (maxTs && maxTs > (this.checkpoint ?? '')) this.checkpoint = maxTs < pollStart ? maxTs : pollStart;
      await this.saveState();
      this.pruneSeen();
      this.lastPollError = undefined;
    } finally {
      this.polling = false;
    }
  }

  private pruneSeen() {
    const cutoff = Date.now() - 4 * OVERLAP_MS - Math.max(5, this.settings.poll_seconds) * 2000;
    for (const [k, t] of this.seen) if (t < cutoff) this.seen.delete(k);
  }

  private async saveState() {
    await this.store.put(INDEX.settings, { id: 'state', checkpoint: this.checkpoint, updated_at: new Date().toISOString() } as any, false);
  }

  private async maybeStart(wf: Workflow, hit: any): Promise<Run | undefined> {
    const alert = hit._source ?? {};
    const tkey = wf.trigger.throttle_key ? renderText(wf.trigger.throttle_key, { alert }).trim() : '';
    const sinceHour = new Date(Date.now() - 3600e3).toISOString();
    const runsLastHour = await this.store.count(INDEX.runs, { bool: { filter: [{ term: { workflow_id: wf.id } }, { range: { started_at: { gte: sinceHour } } }], must_not: [{ term: { 'trigger.kind': 'test' } }] } });
    if (runsLastHour >= this.settings.max_runs_per_hour) {
      if ((this.capWarned.get(wf.id) ?? 0) < Date.now() - 3600e3) {
        this.capWarned.set(wf.id, Date.now());
        this.logger.warn(`socblitzWorkflow: "${wf.name}" hit its cap of ${this.settings.max_runs_per_hour} runs/hour — further alerts are skipped`);
        await this.audit(undefined, 'run_cap', `Workflow "${wf.name}" reached ${this.settings.max_runs_per_hour} runs/hour; further matches skipped`, { workflow: wf.name });
      }
      return undefined;
    }
    if (tkey && !/^[:|\s-]*$/.test(tkey) && wf.trigger.throttle_min > 0) {
      const since = new Date(Date.now() - wf.trigger.throttle_min * 60000).toISOString();
      const dup = await this.store.count(INDEX.runs, { bool: { filter: [{ term: { workflow_id: wf.id } }, { term: { throttle_key: tkey } }, { range: { started_at: { gte: since } } }], must_not: [{ term: { 'trigger.kind': 'test' } }] } });
      if (dup > 0) return undefined;
    }
    return this.startRun(wf, { alert, alert_id: hit._id, alert_index: hit._index }, 'alert', 'engine', { throttleKey: tkey });
  }

  /** Start a run (from the poller, a manual "run on this alert", or a test). */
  async startRun(
    wf: Workflow,
    src: { alert: Record<string, any>; alert_id?: string; alert_index?: string },
    kind: Run['trigger']['kind'],
    startedBy: string,
    opts: { throttleKey?: string; forceSimulate?: boolean } = {}
  ): Promise<Run> {
    const now = new Date().toISOString();
    const a = src.alert ?? {};
    const run: Run = {
      id: newId(),
      workflow_id: wf.id,
      workflow_name: wf.name,
      workflow_version: wf.version,
      steps_snapshot: JSON.parse(JSON.stringify(wf.steps)),
      containment: opts.forceSimulate || kind === 'test' ? 'simulate' : wf.containment,
      trigger: { kind, alert_id: src.alert_id, alert_index: src.alert_index, rule_id: a.rule?.id, rule_description: a.rule?.description, level: a.rule?.level, agent: a.agent?.name, started_by: startedBy },
      alert: a,
      throttle_key: opts.throttleKey || undefined,
      status: 'running',
      started_at: now,
      updated_at: now,
      results: [],
      vars: {},
      actions_live: 0,
      actions_simulated: 0,
      manual_minutes: wf.manual_minutes ?? 0,
    };
    await this.store.put(INDEX.runs, run);
    if (kind !== 'test') {
      const latest = this.getWorkflow(wf.id);
      if (latest) {
        latest.last_run_at = now;
        latest.runs_total = (latest.runs_total ?? 0) + 1;
        await this.store.put(INDEX.workflows, latest, false);
      }
    }
    // run in the background; the caller gets the run id immediately
    setImmediate(() => this.executor.advance(run.id).catch((e) => this.logger.warn(`socblitzWorkflow: run ${run.id}: ${e?.message ?? e}`)));
    return run;
  }

  /** Resume runs whose wait expired or whose approval timed out. */
  private async tick(): Promise<void> {
    if (!this.started) return;
    const now = new Date().toISOString();
    const due = await this.store.search<Run>(INDEX.runs, {
      query: { bool: { should: [
        { bool: { filter: [{ term: { status: 'waiting' } }, { range: { resume_at: { lte: now } } }] } },
        { term: { status: 'awaiting_approval' } },
      ], minimum_should_match: 1 } },
      _source: ['id', 'status', 'pending', 'trigger'],
    }, 200);
    for (const r of due) {
      if (r.status === 'awaiting_approval' && r.pending && Date.parse(r.pending.expires_at) > Date.now()) continue;
      if (this.settings.paused && r.trigger?.kind !== 'test') continue;
      await this.executor.advance(r.id);
    }
  }

  async decide(runId: string, decision: 'approved' | 'rejected', user: string, comment?: string): Promise<Run | undefined> {
    const run = await this.store.get<Run>(INDEX.runs, runId);
    if (!run) throw Object.assign(new Error('Run not found'), { statusCode: 404 });
    if (run.status !== 'awaiting_approval' || !run.pending) throw Object.assign(new Error('This run is not waiting for an approval'), { statusCode: 409 });
    run.decisions = { ...(run.decisions ?? {}), [run.pending.step_id]: { decision, by: user, comment, at: new Date().toISOString() } };
    await this.store.put(INDEX.runs, run);
    await this.audit(run, decision === 'approved' ? 'approval_granted' : 'approval_rejected', `${user} ${decision} "${run.pending.message}"${comment ? ` — ${comment}` : ''}`);
    return this.executor.advance(runId);
  }

  /**
   * Run containment steps that are not a saved workflow — the AI Analyst's
   * approved response actions. They go through the same executor, so the
   * kill switch, protected IPs / accounts / agents, the hourly live-action
   * budget and the audit events apply exactly as for a saved workflow, and
   * the run shows up in Workflows › Runs.
   */
  async startAdhoc(input: { source: string; name: string; steps: Step[]; alert: Record<string, any>; containment: 'simulate' | 'live'; startedBy: string; manualMinutes?: number }): Promise<Run> {
    if (this.settings.paused) throw Object.assign(new Error('Workflow automation is paused (Workflows › Settings kill switch) — nothing was run'), { statusCode: 409 });
    const allowed = new Set(['contain.block_ip', 'contain.disable_account', 'contain.isolate_host', 'contain.collect_triage']);
    const bad = input.steps.filter((s) => !allowed.has(s.type));
    if (!input.steps.length || bad.length) throw Object.assign(new Error(`Ad-hoc runs only take containment steps${bad.length ? ` (got ${bad.map((s) => s.type).join(', ')})` : ''}`), { statusCode: 400 });
    const now = new Date().toISOString();
    const wf: Workflow = {
      id: `adhoc:${input.source}`.slice(0, 100), name: input.name.slice(0, 200), description: '', enabled: true, containment: input.containment,
      trigger: { rule_ids: [], groups: [], min_level: 0, conditions: [] } as any, steps: input.steps, manual_minutes: input.manualMinutes ?? 10, tags: [input.source],
      version: 1, created_at: now, created_by: input.startedBy, updated_at: now, updated_by: input.startedBy,
    };
    return this.startRun(wf, { alert: input.alert }, 'manual', input.startedBy);
  }

  async getRun(id: string): Promise<Run | undefined> {
    return this.store.get<Run>(INDEX.runs, id);
  }

  async cancel(runId: string, user: string): Promise<Run | undefined> {
    const run = await this.store.get<Run>(INDEX.runs, runId);
    if (!run) throw Object.assign(new Error('Run not found'), { statusCode: 404 });
    if (RUN_FINAL.includes(run.status)) return run;
    run.status = 'cancelled';
    run.error = `Cancelled by ${user}`;
    run.pending = undefined;
    run.finished_at = run.updated_at = new Date().toISOString();
    await this.store.put(INDEX.runs, run);
    return run;
  }

  // ------------------------------------------------------------ execution env

  private takeLiveBudget(): boolean {
    const cutoff = Date.now() - 3600e3;
    while (this.liveActions.length && this.liveActions[0] < cutoff) this.liveActions.shift();
    if (this.liveActions.length >= this.settings.max_live_actions_per_hour) return false;
    this.liveActions.push(Date.now());
    return true;
  }

  async agents(): Promise<ManagerAgent[]> {
    if (this.agentCache && Date.now() - this.agentCache.at < 60000) return this.agentCache.agents;
    const agents = await this.manager.agents();
    this.agentCache = { at: Date.now(), agents };
    return agents;
  }

  async audit(run: Run | undefined, kind: string, message: string, extra: Record<string, any> = {}, force = false): Promise<void> {
    if (!this.settings.forward_events && !force) return;
    const ev = {
      socblitz_workflow: {
        kind, message,
        ...(run ? { workflow: run.workflow_name, workflow_id: run.workflow_id, run_id: run.id, mode: run.containment, run_kind: run.trigger.kind, case: run.case?.case_number } : {}),
        ...extra,
      },
    };
    try {
      await this.manager.ingestEvents([JSON.stringify(ev)]);
    } catch (e: any) {
      this.logger.debug(`socblitzWorkflow: audit event not sent: ${e?.message ?? e}`);
    }
  }

  private async env(run: Run): Promise<ExecEnv> {
    return {
      client: this.client,
      manager: this.manager,
      forensics: this.forensics,
      cases: this.cases,
      settings: this.settings,
      alertsPattern: this.alertsPattern(),
      logger: this.logger,
      run,
      simulate: run.containment !== 'live',
      actor: `workflow:${run.workflow_name}`,
      agents: () => this.agents(),
      managerBlock: async (ip, timeoutS, message) => {
        // top-level srcip -> data.srcip, which firewall-drop reads from the alert
        await this.manager.ingestEvents([JSON.stringify({
          socblitz_workflow: { kind: 'manager_block', message, ip, timeout: String(timeoutS), workflow: run.workflow_name, workflow_id: run.workflow_id, run_id: run.id, mode: run.containment },
          srcip: ip,
        })]);
      },
      takeLiveBudget: () => this.takeLiveBudget(),
      // test runs never page anyone through Wazuh alerts, except explicit "Raise Wazuh alert" steps
      audit: (kind, message, extra, force) => (run.trigger.kind === 'test' && !force ? Promise.resolve() : this.audit(run, kind, message, extra, force)),
    };
  }

  // ------------------------------------------------------------ queries for the UI

  async sampleAlerts(trigger: Workflow['trigger'], size = 20): Promise<AlertSample[]> {
    const fake = { id: 'sample', trigger } as Workflow;
    const r = await this.client.search({
      index: this.alertsPattern(), size, ignore_unavailable: true,
      body: { query: { bool: { filter: [{ range: { timestamp: { gte: 'now-30d' } } }, this.triggerClause(fake)] } }, sort: [{ timestamp: 'desc' }] },
    } as any);
    return ((r.body as any)?.hits?.hits ?? []).map((h: any) => ({
      _id: h._id, _index: h._index, timestamp: h._source?.timestamp, rule_id: h._source?.rule?.id, level: h._source?.rule?.level,
      description: h._source?.rule?.description, agent: h._source?.agent?.name, srcip: h._source?.data?.srcip ?? h._source?.data?.win?.eventdata?.ipAddress,
      source: h._source,
    }));
  }

  async alertById(index: string, id: string): Promise<{ alert: any; alert_id: string; alert_index: string }> {
    const r = await this.client.get({ index, id } as any);
    return { alert: (r.body as any)._source, alert_id: id, alert_index: index };
  }

  async status(): Promise<EngineStatus> {
    return {
      started: this.started,
      scheduler: this.opts.scheduler,
      paused: this.settings.paused,
      checkpoint: this.checkpoint,
      last_poll_at: this.lastPollAt,
      last_poll_error: this.lastPollError,
      alerts_pattern: this.alertsPattern(),
      workflows_enabled: this.workflows.filter((w) => w.enabled).length,
      forensics: !!this.forensics?.velociraptor.isConfigured(),
      manager: this.manager.available(),
      cases: this.cases.status(this.settings),
    };
  }

  async overview(): Promise<Overview> {
    const d1 = new Date(Date.now() - 86400e3).toISOString();
    const d7 = new Date(Date.now() - 7 * 86400e3).toISOString();
    const notTest = { must_not: [{ term: { 'trigger.kind': 'test' } }] };
    const aggs = await this.store.agg(INDEX.runs, {
      query: { bool: { filter: [{ range: { started_at: { gte: d7 } } }], ...notTest } },
      aggs: {
        d1: { filter: { range: { started_at: { gte: d1 } } }, aggs: { failed: { filter: { term: { status: 'failed' } } }, live: { sum: { field: 'actions_live' } }, sim: { sum: { field: 'actions_simulated' } } } },
        minutes: { sum: { field: 'manual_minutes' } },
        cases: { filter: { exists: { field: 'case.id' } }, aggs: { distinct: { cardinality: { field: 'case.id' } } } },
        by_wf: { terms: { field: 'workflow_id', size: 20 }, aggs: { name: { terms: { field: 'workflow_name', size: 1 } }, failed: { filter: { term: { status: 'failed' } } } } },
        per_day: { date_histogram: { field: 'started_at', calendar_interval: 'day', min_doc_count: 0, extended_bounds: { min: d7.slice(0, 10), max: new Date().toISOString().slice(0, 10) } }, aggs: { contained: { filter: { exists: { field: 'contained_at' } } } } },
        ttc: { filter: { exists: { field: 'contained_at' } }, aggs: { s: { percentiles: { script: { source: "doc['contained_at'].value.toInstant().toEpochMilli() - doc['started_at'].value.toInstant().toEpochMilli()", lang: 'painless' }, percents: [50] } } } },
      },
    });
    const awaiting = await this.store.count(INDEX.runs, { term: { status: 'awaiting_approval' } });
    const recent = await this.store.search<Run>(INDEX.runs, { query: { match_all: {} }, sort: [{ started_at: 'desc' }], _source: { excludes: ['steps_snapshot', 'alert'] } }, 15);
    const ttc = aggs.ttc?.s?.values?.['50.0'];
    return {
      workflows: this.workflows.length,
      enabled: this.workflows.filter((w) => w.enabled).length,
      live: this.workflows.filter((w) => w.enabled && w.containment === 'live').length,
      runs_24h: aggs.d1?.doc_count ?? 0,
      runs_7d: (aggs.per_day?.buckets ?? []).reduce((a: number, b: any) => a + b.doc_count, 0),
      failed_24h: aggs.d1?.failed?.doc_count ?? 0,
      awaiting_approval: awaiting,
      actions_live_24h: aggs.d1?.live?.value ?? 0,
      actions_simulated_24h: aggs.d1?.sim?.value ?? 0,
      cases_opened_7d: aggs.cases?.distinct?.value ?? 0,
      minutes_saved_7d: aggs.minutes?.value ?? 0,
      median_seconds_to_contain: typeof ttc === 'number' && isFinite(ttc) ? Math.round(ttc / 1000) : undefined,
      by_workflow: (aggs.by_wf?.buckets ?? []).map((b: any) => ({ id: b.key, name: b.name?.buckets?.[0]?.key ?? b.key, runs: b.doc_count, failed: b.failed?.doc_count ?? 0 })),
      per_day: (aggs.per_day?.buckets ?? []).map((b: any) => ({ day: b.key_as_string?.slice(0, 10) ?? '', runs: b.doc_count, contained: b.contained?.doc_count ?? 0 })),
      recent,
    };
  }
}
