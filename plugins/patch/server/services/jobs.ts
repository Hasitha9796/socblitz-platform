/*
 * Patch jobs and runs.
 *
 * A run has a kind — patch, scan or reboot — and a target set. Targets are
 * resolved to Wazuh agents, each agent to its Velociraptor client, and the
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
import { CveSummary, JobSchedule, JobTargets, PatchHost, PatchJob, PatchRun, PatchSelection, PatchUpdate, RebootPolicy, RunKind, RunStatus, RunTarget } from '../../common';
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
    if (!this.remote?.available) throw Object.assign(new Error('socblitzForensics (Velociraptor) is not available on this dashboard, so endpoints cannot be scanned or patched'), { statusCode: 503 });
    const s = await this.engine.settings();
    const run: PatchRun = {
      id: newId(), kind: input.kind, job_id: input.job?.id ?? '', job_name: input.job?.name ?? '', selection: input.selection, reboot: input.reboot ?? s.default_reboot,
      trigger: input.trigger, started_by: input.startedBy, started_at: now(), status: 'running', targets_total: 0, targets_done: 0, targets_failed: 0, installed_total: 0, targets: [],
    };
    await this.store.put(INDEX.runs, run);
    if (input.job) {
      await this.store.put(INDEX.jobs, { ...input.job, last_run_at: run.started_at, last_run_status: 'running', next_run_at: input.job.enabled ? computeNextRun(input.job.schedule, run.started_at) : undefined });
    }
    this.execute(run, input).catch((e) => this.logger.error(`socblitzPatch: run ${run.id} crashed: ${e?.message ?? e}`));
    return run;
  }

  /** Which packages to ask this host for, given the selection and its last scan. */
  private async planHost(h: PatchHost | undefined, updates: PatchUpdate[], sel: PatchSelection, cves: Map<string, CveSummary>, excludedRe: RegExp[]): Promise<{ mode: PatchMode; packages: string[]; skip?: string }> {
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
      if (run.job_id) {
        const job = await this.getJob(run.job_id);
        if (job) await this.store.put(INDEX.jobs, { ...job, last_run_status: status });
      }
      this.running.delete(run.id);
      if (run.kind === 'scan') { this.engine.scanning = false; this.engine.scanProgress = undefined; }
    };
    if (run.kind === 'scan') { this.engine.scanning = true; }

    try {
      const endpoints = await this.engine.endpoints();
      const chosen = await this.resolveTargets(input.targets, endpoints);
      if (!chosen.length) throw new Error(input.targets.mode === 'all' ? 'the manager reports no enrolled agents' : 'no enrolled agent matches the target set');
      const hosts = new Map((await this.store.all<PatchHost>(INDEX.hosts, { ids: { values: chosen.map((e) => e.agent.id) } })).map((h) => [h.id, h]));
      const excludedRe = (s.excluded_packages ?? []).map((p) => { try { return new RegExp(p, 'i'); } catch { return new RegExp(p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'); } });
      const cves = new Map<string, CveSummary>();
      if (run.kind === 'patch' && input.selection?.mode === 'cves' && input.selection.cves.length) {
        for (const c of await this.store.all<CveSummary>(INDEX.cves, { ids: { values: input.selection.cves } })) cves.set(c.id, c);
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
          else { plans.set(e.agent.id, plan); t.packages = plan.packages; }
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

  private async tick() {
    if (this.ticking) return;
    this.ticking = true;
    try {
      const jobs = await this.listJobs();
      const nowMs = Date.now();
      for (const job of jobs) {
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
          await this.startRun({ kind: 'patch', job, targets: job.targets, selection: job.selection, reboot: job.reboot, trigger: 'schedule', startedBy: 'scheduler' });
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
