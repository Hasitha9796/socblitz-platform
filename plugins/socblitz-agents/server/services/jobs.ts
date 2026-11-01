/*
 * Scripts, jobs and job runs.
 *
 * A run takes a script and a target set, resolves the targets to Wazuh
 * agents, joins each agent to its Digital Forensics client, collects
 * SocBlitz.Remote.Exec on all of them at once and then polls the flows until
 * they finish (or the script's timeout passes). Progress is written to the
 * run document as it goes, so the UI can follow along and a dashboard
 * restart mid-run leaves an honest "running/partial" record rather than a
 * lie.
 *
 * The scheduler ticks every few seconds, finds enabled jobs whose
 * next_run_at has passed, and starts them. Only one dashboard node should
 * run it (config socblitz_agents.scheduler).
 */
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import { Script, Job, JobRun, RunTarget, RunStatus, JobSchedule, TargetOs } from '../../common';
import { Store, INDEX, newId } from './store';
import { ManagerApi, ManagerAgent } from './manager';
import { RemoteService, RemoteError } from './remote';
import { cronNext } from './cron';
import type { ForensicsContract, VrClientInfo, WazuhMonitoringAgent } from '../types';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const now = () => new Date().toISOString();

export function osFamily(platform?: string, name?: string): TargetOs {
  const p = `${platform ?? ''} ${name ?? ''}`.toLowerCase();
  if (p.includes('win')) return 'windows';
  if (p.includes('darwin') || p.includes('mac')) return 'darwin';
  if (p.trim()) return 'linux';
  return 'any';
}

/** When a job should run next, from its schedule and (for intervals) the last run. */
export function computeNextRun(schedule: JobSchedule, lastRunAt?: string, from: Date = new Date()): string | undefined {
  switch (schedule.type) {
    case 'once':
      return schedule.at && new Date(schedule.at) > from && !lastRunAt ? new Date(schedule.at).toISOString() : undefined;
    case 'interval': {
      const every = Math.max(1, Math.floor(schedule.every_minutes ?? 60)) * 60000;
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

export class JobService {
  private timer?: NodeJS.Timeout;
  private ticking = false;
  private readonly running = new Map<string, { cancel: boolean }>();

  constructor(
    private readonly store: Store,
    private readonly manager: ManagerApi,
    private readonly remote: RemoteService | undefined,
    private readonly forensics: ForensicsContract | undefined,
    private readonly internalClient: OpenSearchClient,
    private readonly logger: Logger
  ) {}

  // ---- scripts --------------------------------------------------------

  listScripts = () => this.store.search<Script>(INDEX.scripts, { query: { match_all: {} }, sort: [{ 'name.keyword': { order: 'asc', unmapped_type: 'keyword' } }] }, 1000)
    .then((s) => s.sort((a, b) => a.name.localeCompare(b.name)));
  getScript = (id: string) => this.store.get<Script>(INDEX.scripts, id);
  saveScript = (s: Script) => this.store.put(INDEX.scripts, s);
  deleteScript = (id: string) => this.store.delete(INDEX.scripts, id);

  // ---- jobs -----------------------------------------------------------

  listJobs = () => this.store.search<Job>(INDEX.jobs, { query: { match_all: {} } }, 1000).then((j) => j.sort((a, b) => a.name.localeCompare(b.name)));
  getJob = (id: string) => this.store.get<Job>(INDEX.jobs, id);
  saveJob = (j: Job) => this.store.put(INDEX.jobs, { ...j, next_run_at: j.enabled ? computeNextRun(j.schedule, j.last_run_at) : undefined });
  deleteJob = (id: string) => this.store.delete(INDEX.jobs, id);

  listRuns = (jobId?: string, limit = 100) =>
    this.store.search<JobRun>(
      INDEX.runs,
      { query: jobId ? { term: { job_id: jobId } } : { match_all: {} }, sort: [{ started_at: { order: 'desc' } }] },
      limit
    );
  getRun = (id: string) => this.store.get<JobRun>(INDEX.runs, id);

  cancelRun(id: string) {
    const r = this.running.get(id);
    if (r) r.cancel = true;
    return Boolean(r);
  }

  // ---- running --------------------------------------------------------

  /** Resolve a job's targets against the manager's agent list. */
  private async resolveTargets(job: Pick<Job, 'targets'>): Promise<ManagerAgent[]> {
    const agents = await this.manager.agents();
    const t = job.targets;
    if (t.mode === 'all') return agents;
    if (t.mode === 'groups') return agents.filter((a) => (a.group ?? []).some((g) => t.groups.includes(g)));
    const ids = new Set(t.agents);
    return agents.filter((a) => ids.has(a.id));
  }

  /**
   * Start a run and return immediately with its record; the collection and
   * polling continue in the background (see `execute`).
   */
  async startRun(input: {
    job?: Job;
    script: Script;
    targets: Job['targets'];
    trigger: JobRun['trigger'];
    startedBy: string;
  }): Promise<JobRun> {
    if (!this.remote || !this.forensics) throw new RemoteError('SocBlitz Digital Forensics is not available on this dashboard, so scripts cannot run', 503);
    const run: JobRun = {
      id: newId(),
      job_id: input.job?.id ?? '',
      job_name: input.job?.name ?? '',
      script_id: input.script.id,
      script_name: input.script.name,
      shell: input.script.shell,
      trigger: input.trigger,
      started_by: input.startedBy,
      started_at: now(),
      status: 'running',
      targets_total: 0,
      targets_done: 0,
      targets_failed: 0,
      targets: [],
    };
    await this.store.put(INDEX.runs, run);
    if (input.job) {
      await this.store.put(INDEX.jobs, {
        ...input.job,
        last_run_at: run.started_at,
        last_run_status: 'running',
        next_run_at: input.job.enabled ? computeNextRun(input.job.schedule, run.started_at) : undefined,
      });
    }
    this.execute(run, input.script, input.targets).catch((e) => this.logger.error(`socblitzAgents: run ${run.id} crashed: ${e?.message ?? e}`));
    return run;
  }

  private async execute(run: JobRun, script: Script, targets: Job['targets']) {
    const state = { cancel: false };
    this.running.set(run.id, state);
    const remote = this.remote!;
    const forensics = this.forensics!;
    const finish = async (status: RunStatus) => {
      run.status = status;
      run.finished_at = now();
      await this.store.put(INDEX.runs, run);
      if (run.job_id) {
        const job = await this.getJob(run.job_id);
        if (job) await this.store.put(INDEX.jobs, { ...job, last_run_status: status });
      }
      this.running.delete(run.id);
    };

    try {
      // 1. targets → agents → Digital Forensics clients
      const agents = await this.resolveTargets({ targets });
      const clients = await forensics.vql.searchClients('', 20000);
      const joined = forensics.wazuh.correlate(
        agents.map<WazuhMonitoringAgent>((a) => ({
          id: a.id, name: a.name, ip: a.ip, status: a.status, os_name: a.os?.name ?? '', os_platform: a.os?.platform ?? '',
          version: a.version ?? '', last_keepalive: '', group: a.group ?? [],
        })),
        clients
      );
      const byAgent = new Map<string, VrClientInfo | undefined>();
      for (const e of joined) if (e.wazuh) byAgent.set(e.wazuh.id, e.velociraptor);

      run.targets = agents.map<RunTarget>((a) => {
        const os = osFamily(a.os?.platform, a.os?.name);
        const client = byAgent.get(a.id);
        const t: RunTarget = { agent_id: a.id, hostname: a.name, os, client_id: client?.client_id, state: 'pending' };
        if (script.os !== 'any' && os !== script.os) {
          t.state = 'skipped';
          t.error = `script is for ${script.os}, endpoint is ${os}`;
        } else if (!client) {
          t.state = 'failed';
          t.error = 'no SocBlitz Forensics client is enrolled for this agent';
        } else if (!client.online) {
          t.state = 'failed';
          t.error = 'endpoint is offline';
        }
        return t;
      });
      run.targets_total = run.targets.length;
      await this.store.put(INDEX.runs, run);

      // 2. launch every collection
      const timeout = Math.max(10, Math.min(3600, script.timeout_seconds || 300));
      for (const t of run.targets) {
        if (t.state !== 'pending') continue;
        try {
          const { flow_id } = await remote.exec(t.client_id!, script.shell, script.content, timeout);
          t.flow_id = flow_id;
          t.state = 'running';
          t.started_at = now();
        } catch (e: any) {
          t.state = 'failed';
          t.error = e?.message ?? String(e);
        }
      }
      await this.store.put(INDEX.runs, run);

      // 3. poll until everything settled
      const deadline = Date.now() + (timeout + 60) * 1000;
      let delay = 2000;
      while (run.targets.some((t) => t.state === 'running')) {
        if (state.cancel) {
          for (const t of run.targets) {
            if (t.state !== 'running') continue;
            await remote.cancel(t.client_id!, t.flow_id!).catch(() => undefined);
            t.state = 'failed';
            t.error = 'cancelled';
            t.finished_at = now();
          }
          break;
        }
        if (Date.now() > deadline) {
          for (const t of run.targets) {
            if (t.state !== 'running') continue;
            t.state = 'failed';
            t.error = `no result within ${timeout}s`;
            t.finished_at = now();
          }
          break;
        }
        await sleep(delay);
        delay = Math.min(delay + 1000, 10000);
        for (const t of run.targets) {
          if (t.state !== 'running') continue;
          try {
            const r = await remote.execStatus(t.client_id!, t.flow_id!);
            if (r.state === 'RUNNING') continue;
            t.stdout = r.stdout.slice(0, 200000);
            t.stderr = r.stderr.slice(0, 200000);
            t.return_code = r.return_code;
            t.finished_at = now();
            if (r.state === 'ERROR') {
              t.state = 'failed';
              t.error = r.log || 'collection error';
            } else {
              t.state = r.return_code === 0 || r.return_code === undefined ? 'success' : 'failed';
              if (t.state === 'failed') t.error = `exit code ${r.return_code}`;
            }
          } catch (e: any) {
            t.state = 'failed';
            t.error = e?.message ?? String(e);
            t.finished_at = now();
          }
        }
        run.targets_done = run.targets.filter((t) => t.state === 'success' || t.state === 'failed').length;
        run.targets_failed = run.targets.filter((t) => t.state === 'failed').length;
        await this.store.put(INDEX.runs, run);
      }
      run.targets_done = run.targets.filter((t) => t.state === 'success' || t.state === 'failed').length;
      run.targets_failed = run.targets.filter((t) => t.state === 'failed').length;
      const ok = run.targets.filter((t) => t.state === 'success').length;
      await finish(state.cancel ? 'cancelled' : run.targets_failed === 0 ? 'success' : ok > 0 ? 'partial' : 'failed');
    } catch (e: any) {
      this.logger.error(`socblitzAgents: run ${run.id} failed: ${e?.message ?? e}`);
      for (const t of run.targets) if (t.state === 'pending' || t.state === 'running') { t.state = 'failed'; t.error = e?.message ?? String(e); }
      run.targets_failed = run.targets.filter((t) => t.state === 'failed').length;
      if (!run.targets.length) run.targets.push({ agent_id: '', hostname: '(no targets resolved)', os: 'any', state: 'failed', error: e?.message ?? String(e) });
      await finish('failed');
    }
  }

  // ---- scheduler ------------------------------------------------------

  start(intervalSeconds: number) {
    this.stop();
    this.timer = setInterval(() => this.tick().catch((e) => this.logger.warn(`socblitzAgents: scheduler tick failed: ${e?.message ?? e}`)), intervalSeconds * 1000);
    this.logger.info(`socblitzAgents: job scheduler running every ${intervalSeconds}s`);
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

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
        // Don't stack runs of the same job; a "running" record left by a
        // dashboard restart no longer blocks (it isn't in this.running).
        const last = (await this.listRuns(job.id, 1))[0];
        if (last?.status === 'running' && this.running.has(last.id)) continue;
        const script = await this.getScript(job.script_id);
        if (!script) {
          this.logger.warn(`socblitzAgents: job "${job.name}" points at a deleted script; disabling it`);
          await this.store.put(INDEX.jobs, { ...job, enabled: false, next_run_at: undefined });
          continue;
        }
        this.logger.info(`socblitzAgents: scheduled run of job "${job.name}"`);
        try {
          await this.startRun({ job, script, targets: job.targets, trigger: 'schedule', startedBy: 'scheduler' });
        } catch (e: any) {
          this.logger.warn(`socblitzAgents: job "${job.name}" could not start: ${e?.message ?? e}`);
          // Push next_run_at forward so a persistent failure doesn't spin every tick.
          await this.store.put(INDEX.jobs, { ...job, last_run_status: 'failed', next_run_at: computeNextRun(job.schedule, new Date().toISOString()) });
        }
        if (job.schedule.type === 'once') await this.store.put(INDEX.jobs, { ...(await this.getJob(job.id))!, enabled: false, next_run_at: undefined });
      }
    } finally {
      this.ticking = false;
    }
  }
}
