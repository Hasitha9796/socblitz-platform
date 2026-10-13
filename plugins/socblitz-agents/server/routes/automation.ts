import { schema } from '@osd/config-schema';
import type { IRouter, Logger } from '../../../../src/core/server';
import { API_BASE, SHELLS, Script, Job, MonitorSettings } from '../../common';
import { JobService } from '../services/jobs';
import { MonitorService } from '../services/monitor';
import { newId } from '../services/store';
import { makeGuard, userOf } from './remote';
import { parseCron } from '../services/cron';

const P = API_BASE;
const now = () => new Date().toISOString();

/**
 * `svc` is resolved per request: the services need the indexer client, which
 * only exists once the plugin has started, while routes are registered at
 * setup.
 */
export function defineAutomationRoutes({ router, logger, svc }: { router: IRouter; logger: Logger; svc: () => { jobs: JobService; monitor: MonitorService } }) {
  const guard = makeGuard(logger);
  const idParam = schema.object({ id: schema.string({ minLength: 1 }) });
  const shellSchema = schema.oneOf(SHELLS.map((s) => schema.literal(s)) as any);
  const osSchema = schema.oneOf([schema.literal('any'), schema.literal('windows'), schema.literal('linux'), schema.literal('darwin')]);
  const targetsSchema = schema.object({
    mode: schema.oneOf([schema.literal('agents'), schema.literal('groups'), schema.literal('all')]),
    agents: schema.arrayOf(schema.string(), { defaultValue: [] }),
    groups: schema.arrayOf(schema.string(), { defaultValue: [] }),
  });
  const scheduleSchema = schema.object({
    type: schema.oneOf([schema.literal('manual'), schema.literal('once'), schema.literal('interval'), schema.literal('cron')]),
    at: schema.maybe(schema.string()),
    every_minutes: schema.maybe(schema.number({ min: 1, max: 60 * 24 * 31 })),
    cron: schema.maybe(schema.string({ validate: (v) => { try { parseCron(v); } catch (e: any) { return e.message; } } })),
  });
  const scriptBody = schema.object({
    name: schema.string({ minLength: 1, maxLength: 200 }),
    description: schema.string({ defaultValue: '', maxLength: 2000 }),
    shell: shellSchema,
    os: osSchema,
    content: schema.string({ maxLength: 512 * 1024 }),
    timeout_seconds: schema.number({ defaultValue: 300, min: 10, max: 3600 }),
  });
  const jobBody = schema.object({
    name: schema.string({ minLength: 1, maxLength: 200 }),
    description: schema.string({ defaultValue: '', maxLength: 2000 }),
    script_id: schema.string({ minLength: 1 }),
    targets: targetsSchema,
    schedule: scheduleSchema,
    enabled: schema.boolean({ defaultValue: true }),
  });

  // ---- scripts --------------------------------------------------------
  router.get({ path: `${P}/scripts`, validate: false }, async (c, r, response) => guard(response, () => svc().jobs.listScripts()));
  router.get({ path: `${P}/scripts/{id}`, validate: { params: idParam } }, async (c, request, response) =>
    guard(response, async () => {
      const s = await svc().jobs.getScript(request.params.id);
      if (!s) throw Object.assign(new Error('Script not found'), { statusCode: 404 });
      return s;
    })
  );
  router.post({ path: `${P}/scripts`, validate: { body: scriptBody } }, async (c, request, response) =>
    guard(response, () => {
      const u = userOf(request);
      const s: Script = { id: newId(), ...(request.body as any), created_at: now(), updated_at: now(), created_by: u, updated_by: u };
      return svc().jobs.saveScript(s);
    })
  );
  router.put({ path: `${P}/scripts/{id}`, validate: { params: idParam, body: scriptBody } }, async (c, request, response) =>
    guard(response, async () => {
      const old = await svc().jobs.getScript(request.params.id);
      if (!old) throw Object.assign(new Error('Script not found'), { statusCode: 404 });
      return svc().jobs.saveScript({ ...old, ...(request.body as any), id: old.id, updated_at: now(), updated_by: userOf(request) });
    })
  );
  router.delete({ path: `${P}/scripts/{id}`, validate: { params: idParam } }, async (c, request, response) =>
    guard(response, async () => {
      await svc().jobs.deleteScript(request.params.id);
      return { ok: true };
    })
  );
  /** Ad-hoc "run this script now on these targets" (no job record). */
  router.post({ path: `${P}/scripts/{id}/run`, validate: { params: idParam, body: schema.object({ targets: targetsSchema }) } }, async (c, request, response) =>
    guard(response, async () => {
      const script = await svc().jobs.getScript(request.params.id);
      if (!script) throw Object.assign(new Error('Script not found'), { statusCode: 404 });
      logger.info(`socblitzAgents: ${userOf(request)} runs script "${script.name}" (${request.body.targets.mode})`);
      return svc().jobs.startRun({ script, targets: request.body.targets as any, trigger: 'manual', startedBy: userOf(request) });
    })
  );

  // ---- jobs -----------------------------------------------------------
  router.get({ path: `${P}/jobs`, validate: false }, async (c, r, response) => guard(response, () => svc().jobs.listJobs()));
  router.post({ path: `${P}/jobs`, validate: { body: jobBody } }, async (c, request, response) =>
    guard(response, async () => {
      const script = await svc().jobs.getScript(request.body.script_id);
      if (!script) throw Object.assign(new Error('Script not found'), { statusCode: 400 });
      const j: Job = { id: newId(), ...(request.body as any), script_name: script.name, created_at: now(), updated_at: now(), created_by: userOf(request) };
      return svc().jobs.saveJob(j);
    })
  );
  router.put({ path: `${P}/jobs/{id}`, validate: { params: idParam, body: jobBody } }, async (c, request, response) =>
    guard(response, async () => {
      const old = await svc().jobs.getJob(request.params.id);
      if (!old) throw Object.assign(new Error('Job not found'), { statusCode: 404 });
      const script = await svc().jobs.getScript(request.body.script_id);
      if (!script) throw Object.assign(new Error('Script not found'), { statusCode: 400 });
      return svc().jobs.saveJob({ ...old, ...(request.body as any), id: old.id, script_name: script.name, updated_at: now() });
    })
  );
  router.delete({ path: `${P}/jobs/{id}`, validate: { params: idParam } }, async (c, request, response) =>
    guard(response, async () => {
      await svc().jobs.deleteJob(request.params.id);
      return { ok: true };
    })
  );
  router.post({ path: `${P}/jobs/{id}/run`, validate: { params: idParam } }, async (c, request, response) =>
    guard(response, async () => {
      const job = await svc().jobs.getJob(request.params.id);
      if (!job) throw Object.assign(new Error('Job not found'), { statusCode: 404 });
      const script = await svc().jobs.getScript(job.script_id);
      if (!script) throw Object.assign(new Error('The job\'s script no longer exists'), { statusCode: 400 });
      logger.info(`socblitzAgents: ${userOf(request)} runs job "${job.name}"`);
      return svc().jobs.startRun({ job, script, targets: job.targets, trigger: 'manual', startedBy: userOf(request) });
    })
  );
  router.get(
    { path: `${P}/runs`, validate: { query: schema.object({ job_id: schema.maybe(schema.string()), limit: schema.number({ defaultValue: 100, min: 1, max: 1000 }) }) } },
    async (c, request, response) => guard(response, () => svc().jobs.listRuns(request.query.job_id || undefined, request.query.limit))
  );
  router.get({ path: `${P}/runs/{id}`, validate: { params: idParam } }, async (c, request, response) =>
    guard(response, async () => {
      const run = await svc().jobs.getRun(request.params.id);
      if (!run) throw Object.assign(new Error('Run not found'), { statusCode: 404 });
      return run;
    })
  );
  router.post({ path: `${P}/runs/{id}/cancel`, validate: { params: idParam } }, async (c, request, response) =>
    guard(response, async () => ({ cancelling: svc().jobs.cancelRun(request.params.id) }))
  );

  // ---- monitoring -----------------------------------------------------
  router.get({ path: `${P}/monitor/settings`, validate: false }, async (c, r, response) => guard(response, () => svc().monitor.settings()));
  router.put(
    {
      path: `${P}/monitor/settings`,
      validate: {
        body: schema.object({
          enabled: schema.boolean(),
          frequency_seconds: schema.number({ min: 15, max: 3600 }),
          cpu_percent: schema.number({ min: 1, max: 100 }),
          mem_percent: schema.number({ min: 1, max: 100 }),
          disk_percent: schema.number({ min: 1, max: 100 }),
          sustained_samples: schema.number({ min: 1, max: 60 }),
          alert_to_wazuh: schema.boolean(),
        }),
      },
    },
    async (c, request, response) =>
      guard(response, () => {
        logger.info(`socblitzAgents: ${userOf(request)} saves monitor settings (enabled=${request.body.enabled})`);
        return svc().monitor.saveSettings(request.body as MonitorSettings, userOf(request));
      })
  );
  router.get({ path: `${P}/monitor/fleet`, validate: false }, async (c, r, response) => guard(response, () => svc().monitor.fleet()));
  router.get(
    { path: `${P}/monitor/events`, validate: { query: schema.object({ limit: schema.number({ defaultValue: 200, min: 1, max: 2000 }), client_id: schema.maybe(schema.string()) }) } },
    async (c, request, response) => guard(response, () => svc().monitor.listEvents(request.query.limit, request.query.client_id || undefined))
  );
}
