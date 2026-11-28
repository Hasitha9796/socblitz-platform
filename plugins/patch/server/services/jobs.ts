/*
 * Patch jobs and runs.
 *
 * A run has a kind — patch, scan or reboot — and a target set. Targets are
 * resolved to Wazuh agents, each agent to its Digital Forensics client, and the
 * per-endpoint operation runs with bounded concurrency. Progress is written
 * to the run document as it goes so the UI can follow along, and a
 * dashboard restart mid-run leaves an honest "running" record.
 *
 * For a patch run the selection (security / all / packages / CVEs) is turned
 * into an explicit package list per host from the host's last scan, minus
 * anything excluded, so what was asked of the endpoint is recorded exactly.
 * Hosts never scanned fall back to the package manager's own "security" or
 * "all" mode.
 */
import type { Logger } from '../../../../src/core/server';
import { CveSummary, JobSchedule, JobTargets, PatchHost, PatchJob, PatchRun, PatchSelection, PatchUpdate, RebootPolicy, RunKind, RunStatus, RunTarget, RolloutState, prioRank } from '../../common';
import { Store, INDEX, newId } from './store';
import { cronNext } from './cron';
import { Engine, Endpoint } from './engine';
import type { RemoteService, PatchMode } from './remote';

const now = () => new Date().toISOString();

export function computeNextRun(schedule: JobSchedule, lastRunAt?: string, from: Date = new Date()): string | undefined {
  switch (schedule.type) {
    case 'once':
      return schedule.at && new Date(schedule.at) > from && !lastRunAt ? new Date(schedule.at).toISOString() : undefined;
    case 'interval': {
      const every = Math.max(1, Math.floor(schedule.every_hours ?? 24)) * 3600000;
      const base = lastRunAt ? new Date(lastRunAt).getTime() : from.getTime();
      let next = base + every;
      while (next <= from.getTime()) next += every;
      return new Date(next).toISOString();
    }
    case 'cron':
      return schedule.cron ? cronNext(schedule.cron, from)?.toISOString() : undefined;
    default:
      return undefined;
  }
}

export interface StartRunInput {
  kind: RunKind;
  job?: PatchJob;
  targets: JobTargets;
  selection?: PatchSelection;
  reboot?: RebootPolicy;
  trigger: PatchRun['trigger'];
  startedBy: string;
  /** scan runs: refresh the package index on the endpoint first */
  refresh?: boolean;
  /** staged rollout: this run is one ring */
  ring?: { index: number; name: string; rollout_id: string; exclude: string[] };
}

export class JobService {
  private timer?: NodeJS.Timeout;
  private ticking = false;
  private readonly running = new Map<string, { cancel: boolean }>();

  constructor(private readonly store: Store, private readonly engine: Engine, private readonly remote: RemoteService | undefined, private readonly concurrency: number, private readonly logger: Logger) {}

  // ---- jobs -----------------------------------------------------------

  listJobs = () => this.store.search<PatchJob>(INDEX.jobs, { query: { match_all: {} } }, 1000).then((j) => j.sort((a, b) => a.name.localeCompare(b.name)));
  getJob = (id: string) => this.store.get<PatchJob>(INDEX.jobs, id);
  saveJob = (j: PatchJob) => this.store.put(INDEX.jobs, { ...j, next_run_at: j.enabled ? computeNextRun(j.schedule, j.last_run_at) : undefined });
  deleteJob = (id: string) => this.store.delete(INDEX.jobs, id);

  listRuns = (q: { jobId?: string; agentId?: string; kind?: RunKind; limit?: number } = {}) => {
    const filter: any[] = [];
    if (q.jobId) filter.push({ term: { job_id: q.jobId } });
    if (q.agentId) filter.push({ term: { 'targets.agent_id': q.agentId } });
    if (q.kind) filter.push({ term: { kind: q.kind } });
    return this.store.search<PatchRun>(INDEX.runs, { query: filter.length ? { bool: { filter } } : { match_all: {} }, sort: [{ started_at: { order: 'desc' } }] }, q.limit ?? 100);
  };
  getRun = (id: string) => this.store.get<PatchRun>(INDEX.runs, id);
  isRunning = (id: string) => this.running.has(id);
  cancelRun(id: string) { const r = this.running.get(id); if (r) r.cancel = true; return Boolean(r); }

  // ---- runs -----------------------------------------------------------

  private async resolveTargets(t: JobTargets, endpoints: Map<string, Endpoint>): Promise<Endpoint[]> {
    const all = [...endpoints.values()];
    if (t.mode === 'all') return all;
    if (t.mode === 'groups') return all.filter((e) => (e.agent.group ?? []).some((g) => t.groups.includes(g)));
    const ids = new Set(t.agents);
    return all.filter((e) => ids.has(e.agent.id));
  }

  async startRun(input: StartRunInput): Promise<PatchRun> {
    if (!this.remote?.available) throw Object.assign(new Error('SocBlitz Digital Forensics is not available on this dashboard, so endpoints cannot be scanned or patched'), { statusCode: 503 });
    const s = await this.engine.settings();
    const run: PatchRun = {
      id: newId(), kind: input.kind, job_id: input.job?.id ?? '', job_name: input.job?.name ?? '', selection: input.selection, reboot: input.reboot ?? s.default_reboot,
      ring: input.ring?.index, ring_name: input.ring?.name, rollout_id: input.ring?.rollout_id,
      trigger: input.trigger, started_by: input.startedBy, started_at: now(), status: 'running', targets_total: 0, targets_done: 0, targets_failed: 0, installed_total: 0, targets: [],
    };
    await this.store.put(INDEX.runs, run);
    if (input.job && !input.ring) {
      await this.store.put(INDEX.jobs, { ...input.job, last_run_at: run.started_at, last_run_status: 'running', next_run_at: input.job.enabled ? computeNextRun(input.job.schedule, run.started_at) : undefined });
    }
    this.execute(run, input).catch((e) => this.logger.error(`socblitzPatch: run ${run.id} crashed: ${e?.message ?? e}`));
    return run;
  }

  /** Which packages to ask this host for, given the selection and its last scan. */
  private async planHost(h: PatchHost | undefined, updates: PatchUpdate[], sel: PatchSelection, cves: Map<string, CveSummary>, excludedRe: RegExp[]): Promise<{ mode: PatchMode; packages: string[]; skip?: string; why?: string }> {
    const usable = updates.filter((u) => !u.excluded && !excludedRe.some((re) => re.test(u.name) || (u.title ? re.test(u.title) : false)));
    const names = (list: PatchUpdate[]) => [...new Set(list.map((u) => u.name))].sort();
    switch (sel.mode) {
      case 'security':
        if (!h?.scanned_at) return { mode: 'security', packages: [] };
        return usable.some((u) => u.security) ? { mode: 'selected', packages: names(usable.filter((u) => u.security)) } : { mode: 'selected', packages: [], skip: 'no security updates pending' };
      case 'all':
        if (!h?.scanned_at) return { mode: 'all', packages: [] };
        return usable.length ? { mode: 'selected', packages: names(usable) } : { mode: 'selected', packages: [], skip: 'no updates pending' };
      case 'packages': {
        const want = new Set(sel.packages);
        const have = usable.filter((u) => want.has(u.name) || (u.kb && want.has(u.kb)));
        if (!h?.scanned_at) return { mode: 'selected', packages: sel.packages };   // unknown — let the package manager decide
        return have.length ? { mode: 'selected', packages: names(have) } : { mode: 'selected', packages: [], skip: 'none of the selected packages has an update pending here' };
      }
      case 'cves': {
        if (!h) return { mode: 'selected', packages: [], skip: 'host unknown' };
        const pkgs = new Set<string>();
        for (const id of sel.cves) {
          const c = cves.get(id);
          if (!c || !c.hosts.includes(h.id)) continue;
          for (const u of usable) if (u.cves.includes(id) || c.packages.includes(u.name)) pkgs.add(u.name);
        }
        return pkgs.size ? { mode: 'selected', packages: [...pkgs].sort() } : { mode: 'selected', packages: [], skip: 'no available update fixes the selected CVE(s) on this host' };
      }
      case 'risk': {
        if (!h?.scanned_at) return { mode: 'selected', packages: [], skip: 'host not scanned yet — risk-based selection needs its update list' };
        const max = prioRank(sel.min_priority ?? 'P1');
        const hits = usable.filter((u) => u.cves.some((id) => { const c = cves.get(id); return c && c.status !== 'excepted' && (sel.kev_only ? c.kev : prioRank(c.priority) <= max); }));
        const label = sel.kev_only ? 'CISA KEV' : `${sel.min_priority ?? 'P1'}+`;
        return hits.length ? { mode: 'selected', packages: names(hits), why: `${hits.length} update(s) fix ${label} CVEs` } : { mode: 'selected', packages: [], skip: `no pending update fixes a ${label} CVE here` };
      }
    }
  }

  private async execute(run: PatchRun, input: StartRunInput) {
    const state = { cancel: false };
    this.running.set(run.id, state);
    const s = await this.engine.settings();
    const save = () => this.store.put(INDEX.runs, run);
    const finish = async (status: RunStatus) => {
      run.status = status;
      run.finished_at = now();
      run.targets_done = run.targets.filter((t) => t.state === 'success' || t.state === 'failed').length;
      run.targets_failed = run.targets.filter((t) => t.state === 'failed').length;
      run.installed_total = run.targets.reduce((a, t) => a + (t.installed?.length ?? 0), 0);
      await save();
      if (run.job_id && !run.rollout_id) {
        const job = await this.getJob(run.job_id);
        if (job) await this.store.put(INDEX.jobs, { ...job, last_run_status: status });
      }
      this.running.delete(run.id);
      if (run.kind === 'scan') { this.engine.scanning = false; this.engine.scanProgress = undefined; }
      if (run.rollout_id) this.tick().catch(() => undefined);   // let the rollout move on promptly
    };
    if (run.kind === 'scan') { this.engine.scanning = true; }

    try {
      const endpoints = await this.engine.endpoints();
      const exclude = new Set(input.ring?.exclude ?? []);
      const chosen = (await this.resolveTargets(input.targets, endpoints)).filter((e) => !exclude.has(e.agent.id));
      if (!chosen.length) throw new Error(exclude.size ? 'every host of this ring was already covered by an earlier ring' : input.targets.mode === 'all' ? 'the manager reports no enrolled agents' : 'no enrolled agent matches the target set');
      const hosts = new Map((await this.store.all<PatchHost>(INDEX.hosts, { ids: { values: chosen.map((e) => e.agent.id) } })).map((h) => [h.id, h]));
      const excludedRe = (s.excluded_packages ?? []).map((p) => { try { return new RegExp(p, 'i'); } catch { return new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'); } });
      const cves = new Map<string, CveSummary>();
      if (run.kind === 'patch' && input.selection?.mode === 'cves' && input.selection.cves.length) {
        for (const c of await this.store.all<CveSummary>(INDEX.cves, { ids: { values: input.selection.cves } })) cves.set(c.id, c);
      }
      if (run.kind === 'patch' && input.selection?.mode === 'risk') {
        for (const c of await this.store.all<CveSummary>(INDEX.cves, { match_all: {} }, ['id', 'priority', 'kev', 'status'])) cves.set(c.id, c);
      }
      const plans = new Map<string, { mode: PatchMode; packages: string[] }>();
      for (const e of chosen) {
        const t: RunTarget = { agent_id: e.agent.id, hostname: e.agent.name, os: e.os, client_id: e.client?.client_id, state: 'pending' };
        if (!e.client) { t.state = 'failed'; t.error = 'no SocBlitz Forensics client is enrolled for this agent'; }
        else if (!e.client.online) { t.state = 'failed'; t.error = 'endpoint is offline'; }
        else if (run.kind === 'patch') {
          const updates = await this.store.all<PatchUpdate>(INDEX.updates, { term: { agent_id: e.agent.id } });
          const plan = await this.planHost(hosts.get(e.agent.id), updates, input.selection!, cves, excludedRe);
          if (plan.skip) { t.state = 'skipped'; t.error = plan.skip; }
          else { plans.set(e.agent.id, plan); t.packages = plan.packages; if (plan.why) t.log = plan.why; }
        }
        run.targets.push(t);
      }
      run.targets_total = run.targets.length;
      if (run.kind === 'scan') this.engine.scanProgress = { done: 0, total: run.targets.filter((t) => t.state === 'pending').length };
      await save();

      const queue = run.targets.filter((t) => t.state === 'pending');
      let saveTimer: NodeJS.Timeout | undefined;
      const scheduleSave = () => { if (!saveTimer) saveTimer = setTimeout(() => { saveTimer = undefined; save().catch(() => undefined); }, 1500); };
      const worker = async () => {
        for (;;) {
          const t = queue.shift();
          if (!t) return;
          if (state.cancel) { t.state = 'failed'; t.error = 'cancelled'; continue; }
          t.state = 'running';
          t.started_at = now();
          scheduleSave();
          try {
            await this.runTarget(run, t, endpoints.get(t.agent_id)!, plans.get(t.agent_id), input, s);
          } catch (e: any) {
            t.state = 'failed';
            t.error = e?.message ?? String(e);
          }
          t.finished_at = now();
          run.targets_done = run.targets.filter((x) => x.state === 'success' || x.state === 'failed').length;
          run.targets_failed = run.targets.filter((x) => x.state === 'failed').length;
          if (run.kind === 'scan' && this.engine.scanProgress) this.engine.scanProgress.done++;
          scheduleSave();
        }
      };
      await Promise.all(Array.from({ length: Math.max(1, this.concurrency) }, () => worker()));
      if (saveTimer) clearTimeout(saveTimer);
      const ok = run.targets.filter((t) => t.state === 'success').length;
      const failed = run.targets.filter((t) => t.state === 'failed').length;
      await finish(state.cancel ? 'cancelled' : failed === 0 ? 'success' : ok > 0 ? 'partial' : 'failed');
      if (run.kind === 'scan') { this.engine.lastScanError = failed && !ok ? 'every endpoint failed to scan' : undefined; }
      // the picture changed: re-link CVEs, rescore, alert
      if (run.kind !== 'reboot') this.engine.sync().catch((e) => this.logger.warn(`socblitzPatch: post-run sync failed: ${e?.message ?? e}`));
    } catch (e: any) {
      this.logger.error(`socblitzPatch: run ${run.id} failed: ${e?.message ?? e}`);
      for (const t of run.targets) if (t.state === 'pending' || t.state === 'running') { t.state = 'failed'; t.error = e?.message ?? String(e); }
      if (!run.targets.length) run.targets.push({ agent_id: '', hostname: '(no targets resolved)', os: 'unknown', state: 'failed', error: e?.message ?? String(e) });
      await finish('failed');
    }
  }

  private async runTarget(run: PatchRun, t: RunTarget, e: Endpoint, plan: { mode: PatchMode; packages: string[] } | undefined, input: StartRunInput, s: import('../../common').PatchSettings) {
    const remote = this.remote!;
    const host = (await this.store.get<PatchHost>(INDEX.hosts, t.agent_id));
    const os = e.os;
    if (run.kind === 'scan') {
      const h = await this.engine.scanHost(t.agent_id, { refresh: input.refresh, endpoint: e });
      t.state = 'success';
      t.log = `${h.updates_total} update(s) available, ${h.updates_security} security${h.reboot_required ? ', reboot required' : ''}${h.scan_error ? `; warnings: ${h.scan_error}` : ''}`;
      t.reboot_required = h.reboot_required;
      return;
    }
    if (run.kind === 'reboot') {
      const r = await remote.reboot(t.client_id!, os, 60);
      t.state = r.ok ? 'success' : 'failed';
      t.rebooted = r.ok;
      t.log = r.ok ? `reboot scheduled in ${r.scheduled_in_seconds}s` : 'reboot command failed';
      if (host && s.alert_to_wazuh) await this.engine.forward([this.engine.event(host, 'reboot', `${host.agent_name}: reboot issued by ${run.started_by}`, { run_id: run.id, ok: r.ok })]);
      return;
    }
    // patch
    const r = await remote.apply(t.client_id!, os, plan!.mode, plan!.packages, s.apply_timeout_seconds);
    t.installed = r.installed;
    t.failed = r.failed;
    t.return_code = r.rc;
    t.reboot_required = r.reboot_required;
    t.log = r.log.slice(-6000);
    t.state = r.ok ? 'success' : 'failed';
    if (!r.ok) t.error = r.failed.length ? `${r.failed.length} package(s) failed (exit ${r.rc})` : `package manager exit ${r.rc}`;
    if (host) {
      if (r.installed.length) host.last_patched_at = now();
      if (s.alert_to_wazuh) {
        await this.engine.forward([this.engine.event(host, r.ok ? 'patch_ok' : 'patch_failed',
          `${host.agent_name}: ${r.installed.length} update(s) installed${r.failed.length ? `, ${r.failed.length} failed` : ''}${r.reboot_required ? ', reboot required' : ''} (${run.job_name || 'ad-hoc'} by ${run.started_by})`,
          { run_id: run.id, job: run.job_name, installed: r.installed.length, failed: r.failed.length, reboot_required: r.reboot_required, packages: r.installed.map((i) => i.name).slice(0, 50).join(',') })]);
      }
      await this.store.put(INDEX.hosts, host).catch(() => undefined);
    }
    // refresh this host's picture straight away (cached index, no apt-get update)
    try { await this.engine.scanHost(t.agent_id, { refresh: false, endpoint: e }); } catch (err: any) { t.log += `\n[re-scan failed: ${err?.message ?? err}]`; }
    const policy = run.reboot ?? 'if_required';
    if (policy === 'always' || (policy === 'if_required' && r.reboot_required)) {
      try {
        const rb = await remote.reboot(t.client_id!, os, 60);
        t.rebooted = rb.ok;
        t.log += `\n[reboot ${rb.ok ? `scheduled in ${rb.scheduled_in_seconds}s` : 'failed'}]`;
      } catch (err: any) { t.log += `\n[reboot failed: ${err?.message ?? err}]`; }
    }
  }

  // ---- scheduler ------------------------------------------------------

  start(intervalSeconds: number) {
    this.stop();
    this.timer = setInterval(() => this.tick().catch((e) => this.logger.warn(`socblitzPatch: scheduler tick failed: ${e?.message ?? e}`)), intervalSeconds * 1000);
    this.logger.info(`socblitzPatch: job scheduler running every ${intervalSeconds}s`);
  }

  stop() { if (this.timer) clearInterval(this.timer); this.timer = undefined; }

  // ---- staged rollouts -------------------------------------------------

  /** Start a job: a plain run, or ring 0 of a staged rollout. */
  async startJob(job: PatchJob, trigger: PatchRun['trigger'], startedBy: string): Promise<PatchRun> {
    const ro = job.rollout;
    if (!ro?.enabled || !ro.rings.length) {
      return this.startRun({ kind: 'patch', job, targets: job.targets, selection: job.selection, reboot: job.reboot, trigger, startedBy });
    }
    if (job.rollout_state && (job.rollout_state.status === 'running' || job.rollout_state.status === 'soaking')) {
      throw Object.assign(new Error(`"${job.name}" already has a rollout in progress (ring ${job.rollout_state.ring + 1}/${ro.rings.length}) — abort it first`), { statusCode: 409 });
    }
    const state: RolloutState = { id: newId(), started_at: now(), started_by: startedBy, ring: 0, status: 'running', run_ids: [], covered_agents: [], approved_packages: [] };
    return this.startRing(job, state, trigger);
  }

  private async startRing(job: PatchJob, state: RolloutState, trigger: PatchRun['trigger']): Promise<PatchRun> {
    const ro = job.rollout!;
    const ring = ro.rings[state.ring];
    // later rings install only what earlier rings proved (test-and-approve), unless nothing was tested
    const selection: PatchSelection = state.ring > 0 && ro.approve_tested_only && state.approved_packages.length
      ? { mode: 'packages', packages: state.approved_packages, cves: [] } : job.selection;
    const run = await this.startRun({
      kind: 'patch', job, targets: ring.targets, selection, reboot: job.reboot, trigger, startedBy: state.started_by,
      ring: { index: state.ring, name: ring.name || `Ring ${state.ring + 1}`, rollout_id: state.id, exclude: state.covered_agents },
    });
    const next: RolloutState = { ...state, status: 'running', run_ids: [...state.run_ids, run.id], ring_finished_at: undefined, promote_at: undefined, message: `ring ${state.ring + 1}/${ro.rings.length} (${ring.name || 'unnamed'}) running` };
    await this.store.put(INDEX.jobs, { ...job, rollout_state: next, last_run_at: run.started_at, last_run_status: 'running', next_run_at: job.enabled ? computeNextRun(job.schedule, run.started_at) : undefined });
    return run;
  }

  /** Abort or promote (skip the soak) from the UI. */
  async rolloutAction(jobId: string, action: 'abort' | 'promote', by: string): Promise<PatchJob> {
    const job = await this.getJob(jobId);
    if (!job?.rollout_state) throw Object.assign(new Error('this job has no rollout'), { statusCode: 404 });
    const st = job.rollout_state;
    if (action === 'abort') {
      if (st.status === 'done' || st.status === 'aborted') return job;
      const cur = st.run_ids[st.run_ids.length - 1];
      if (cur) this.cancelRun(cur);
      const next = { ...job, rollout_state: { ...st, status: 'aborted' as const, finished_at: now(), message: `aborted by ${by} at ring ${st.ring + 1}` }, last_run_status: 'cancelled' as RunStatus };
      await this.store.put(INDEX.jobs, next);
      return next;
    }
    if (st.status !== 'soaking' && st.status !== 'halted') throw Object.assign(new Error('only a soaking or halted rollout can be promoted'), { statusCode: 409 });
    const next = { ...job, rollout_state: { ...st, status: 'soaking' as const, promote_at: now(), message: `promoted early by ${by}` } };
    await this.store.put(INDEX.jobs, next);
    await this.advanceRollout(next);
    return (await this.getJob(jobId)) ?? next;
  }

  /** Move a rollout along: ring finished → gate → soak → next ring. */
  private async advanceRollout(job: PatchJob) {
    const ro = job.rollout; const st = job.rollout_state;
    if (!ro || !st || (st.status !== 'running' && st.status !== 'soaking')) return;
    const runId = st.run_ids[st.run_ids.length - 1];
    const run = runId ? await this.getRun(runId) : undefined;
    if (!run) return;
    if (run.status === 'running') {
      if (!this.running.has(run.id) && Date.now() - Date.parse(run.started_at) > 6 * 3600000) {
        await this.store.put(INDEX.jobs, { ...job, rollout_state: { ...st, status: 'halted', message: `ring ${st.ring + 1} run ${run.id} was interrupted (dashboard restart?) — promote to continue or abort` } });
      }
      return;
    }
    const save = (s: RolloutState, extra: Partial<PatchJob> = {}) => this.store.put(INDEX.jobs, { ...job, ...extra, rollout_state: s });
    if (st.status === 'running') {
      const considered = run.targets.filter((t) => t.state === 'success' || t.state === 'failed');
      const ok = considered.filter((t) => t.state === 'success').length;
      const pct = considered.length ? Math.round((100 * ok) / considered.length) : 100;
      const covered = [...new Set([...st.covered_agents, ...run.targets.map((t) => t.agent_id).filter(Boolean)])];
      const approved = [...new Set([...st.approved_packages, ...run.targets.flatMap((t) => (t.state === 'success' ? (t.installed ?? []).map((i) => i.name) : []))])].sort();
      const ringName = run.ring_name ?? `Ring ${st.ring + 1}`;
      if (run.status === 'cancelled' || pct < ro.min_success_pct) {
        const msg = run.status === 'cancelled' ? `${ringName} was cancelled` : `${ringName}: only ${pct}% of hosts succeeded (gate ${ro.min_success_pct}%) — rollout halted`;
        await save({ ...st, status: 'halted', covered_agents: covered, approved_packages: approved, ring_finished_at: run.finished_at, message: msg }, { last_run_status: 'failed' });
        await this.engine.forward([{ socblitz_patch: { type: 'rollout_halted', job: job.name, ring: ringName, success_pct: pct, run_id: run.id, agent_name: job.name, agent_id: '', message: `Patch rollout "${job.name}" halted at ${ringName}: ${msg}` } }]);
        return;
      }
      if (st.ring >= ro.rings.length - 1) {
        await save({ ...st, status: 'done', covered_agents: covered, approved_packages: approved, ring_finished_at: run.finished_at, finished_at: now(), message: `all ${ro.rings.length} ring(s) done — ${approved.length} package(s) rolled out` }, { last_run_status: 'success' });
        return;
      }
      const promoteAt = new Date(Date.parse(run.finished_at ?? now()) + Math.max(0, ro.soak_hours) * 3600000).toISOString();
      await save({ ...st, status: 'soaking', covered_agents: covered, approved_packages: approved, ring_finished_at: run.finished_at, promote_at: promoteAt, message: `${ringName} passed (${pct}% ok, ${approved.length} package(s) approved) — soaking until ${promoteAt}` });
      await this.engine.forward([{ socblitz_patch: { type: 'rollout_ring', job: job.name, ring: ringName, success_pct: pct, run_id: run.id, agent_name: job.name, agent_id: '', message: `Patch rollout "${job.name}": ${ringName} passed with ${pct}% success, next ring after the soak` } }]);
      return;
    }
    // soaking
    if (st.promote_at && Date.parse(st.promote_at) <= Date.now()) {
      const fresh = (await this.getJob(job.id)) ?? job;
      try { await this.startRing(fresh, { ...st, ring: st.ring + 1 }, 'schedule'); }
      catch (e: any) { await save({ ...st, status: 'halted', message: `could not start ring ${st.ring + 2}: ${e?.message ?? e}` }); }
    }
  }

  private async tick() {
    if (this.ticking) return;
    this.ticking = true;
    try {
      const jobs = await this.listJobs();
      const nowMs = Date.now();
      for (const job of jobs) {
        if (job.rollout_state && (job.rollout_state.status === 'running' || job.rollout_state.status === 'soaking')) {
          await this.advanceRollout(job).catch((e) => this.logger.warn(`socblitzPatch: rollout of "${job.name}" failed to advance: ${e?.message ?? e}`));
          continue;   // a rollout in flight blocks the job's next scheduled start
        }
        if (!job.enabled || job.schedule.type === 'manual') continue;
        let next = job.next_run_at;
        if (!next) {
          next = computeNextRun(job.schedule, job.last_run_at);
          if (!next) continue;
          await this.store.put(INDEX.jobs, { ...job, next_run_at: next });
          continue;
        }
        if (new Date(next).getTime() > nowMs) continue;
        const last = (await this.listRuns({ jobId: job.id, limit: 1 }))[0];
        if (last?.status === 'running' && this.running.has(last.id)) continue;
        this.logger.info(`socblitzPatch: scheduled run of job "${job.name}"`);
        try {
          await this.startJob(job, 'schedule', 'scheduler');
        } catch (e: any) {
          this.logger.warn(`socblitzPatch: job "${job.name}" could not start: ${e?.message ?? e}`);
          await this.store.put(INDEX.jobs, { ...job, last_run_status: 'failed', next_run_at: computeNextRun(job.schedule, new Date().toISOString()) });
        }
        if (job.schedule.type === 'once') await this.store.put(INDEX.jobs, { ...(await this.getJob(job.id))!, enabled: false, next_run_at: undefined });
      }
    } finally {
      this.ticking = false;
    }
  }
}
