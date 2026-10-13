import { schema } from '@osd/config-schema';
import type { IRouter, Logger, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import { API_BASE, Run, RUN_FINAL, TEMPLATES, WorkflowInput, WorkflowSettings } from '../../common';
import type { Engine } from '../services/engine';
import { INDEX } from '../services/store';

interface Deps { router: IRouter; logger: Logger; engine: () => Engine; writeRoles: string[] }

/** Caller's name for audit fields: the security plugin knows it, the request object doesn't. */
const userOf = async (context: any, request: OpenSearchDashboardsRequest): Promise<string> => {
  try {
    const { body } = await context.core.opensearch.client.asCurrentUser.transport.request({ method: 'GET', path: '/_plugins/_security/authinfo' });
    if ((body as any)?.user_name) return String((body as any).user_name);
  } catch { /* no security plugin */ }
  const h = request.headers as Record<string, any>;
  return String(h['x-proxy-user'] ?? 'dashboard-user');
};

const anyObject = schema.object({}, { unknowns: 'allow' });
const idParam = schema.object({ id: schema.string({ minLength: 1, maxLength: 64 }) });
const alertRef = schema.object({
  alert_index: schema.maybe(schema.string({ maxLength: 300 })),
  alert_id: schema.maybe(schema.string({ maxLength: 300 })),
  /** For a test without a stored alert: a hand-written alert document. */
  alert: schema.maybe(anyObject),
});

const workflowInput = (b: any): WorkflowInput => ({
  name: String(b.name ?? '').slice(0, 200),
  description: String(b.description ?? '').slice(0, 4000),
  enabled: !!b.enabled,
  containment: b.containment === 'live' ? 'live' : 'simulate',
  trigger: {
    rule_ids: (Array.isArray(b.trigger?.rule_ids) ? b.trigger.rule_ids : []).map(String).filter(Boolean).slice(0, 200),
    groups: (Array.isArray(b.trigger?.groups) ? b.trigger.groups : []).map(String).filter(Boolean).slice(0, 50),
    min_level: Math.max(0, Math.min(16, Number(b.trigger?.min_level) || 0)),
    query: String(b.trigger?.query ?? '').slice(0, 2000),
    throttle_key: String(b.trigger?.throttle_key ?? '').slice(0, 500),
    throttle_min: Math.max(0, Math.min(10080, Number(b.trigger?.throttle_min) || 0)),
  },
  steps: Array.isArray(b.steps) ? b.steps : [],
  manual_minutes: Math.max(0, Math.min(1000, Number(b.manual_minutes) || 0)),
  tags: (Array.isArray(b.tags) ? b.tags : []).map(String).slice(0, 20),
  template_id: b.template_id ? String(b.template_id) : undefined,
});

export function defineRoutes({ router, logger, engine, writeRoles }: Deps) {
  const P = API_BASE;
  const fail = (response: any, e: any) => {
    const status = e?.statusCode ?? e?.meta?.statusCode ?? 500;
    if (status >= 500) logger.error(`socblitzWorkflow: ${e?.message ?? e}`);
    return response.customError({ statusCode: status >= 400 && status < 600 ? status : 500, body: { message: e?.message ?? String(e) } });
  };
  const canWrite = async (context: any): Promise<boolean> => {
    if (writeRoles.includes('*')) return true;
    try {
      const { body } = await context.core.opensearch.client.asCurrentUser.transport.request({ method: 'GET', path: '/_plugins/_security/authinfo' });
      const roles: string[] = [...((body as any).roles ?? []), ...((body as any).backend_roles ?? [])];
      return roles.some((r) => writeRoles.includes(r));
    } catch (e: any) {
      const st = e?.statusCode ?? e?.meta?.statusCode;
      return st === 404 || st === 400;
    }
  };
  const wf404 = (id: string) => {
    const wf = engine().getWorkflow(id);
    if (!wf) throw Object.assign(new Error(`Workflow ${id} not found`), { statusCode: 404 });
    return wf;
  };
  const resolveAlert = async (b: any) => {
    if (b.alert_index && b.alert_id) return engine().alertById(b.alert_index, b.alert_id);
    if (b.alert) return { alert: b.alert };
    throw Object.assign(new Error('Pick an alert (alert_index + alert_id) or pass an alert document'), { statusCode: 400 });
  };

  // ---- status / overview -------------------------------------------------

  router.get({ path: `${P}/status`, validate: false }, async (context, _req, response) => {
    try { return response.ok({ body: { ...(await engine().status()), can_write: await canWrite(context) } }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/overview`, validate: false }, async (_c, _r, response) => {
    try { return response.ok({ body: await engine().overview() }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/templates`, validate: false }, async (_c, _r, response) => response.ok({ body: TEMPLATES }));

  // ---- workflows ---------------------------------------------------------

  router.get({ path: `${P}/workflows`, validate: false }, async (_c, _r, response) => {
    try { return response.ok({ body: engine().listWorkflows() }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/workflows/{id}`, validate: { params: idParam } }, async (_c, request, response) => {
    try { return response.ok({ body: wf404(request.params.id) }); } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/workflows`, validate: { body: anyObject } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().saveWorkflow(undefined, workflowInput(request.body), await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.put({ path: `${P}/workflows/{id}`, validate: { params: idParam, body: anyObject } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().saveWorkflow(request.params.id, workflowInput(request.body), await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.delete({ path: `${P}/workflows/{id}`, validate: { params: idParam } }, async (context, request, response) => {
    try { await engine().deleteWorkflow(request.params.id, await userOf(context, request)); return response.ok({ body: { ok: true } }); } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/workflows/from-template`, validate: { body: schema.object({ template_id: schema.string({ maxLength: 100 }) }) } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().fromTemplate(request.body.template_id, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  /** Recent alerts that match a trigger (saved or being edited) - for testing. */
  router.post({ path: `${P}/samples`, validate: { body: schema.object({ trigger: anyObject, size: schema.number({ defaultValue: 20, min: 1, max: 100 }) }) } }, async (_c, request, response) => {
    try {
      const trig = workflowInput({ trigger: request.body.trigger }).trigger;
      return response.ok({ body: await engine().sampleAlerts(trig, request.body.size) });
    } catch (e) { return fail(response, e); }
  });
  /** Test: always simulated, never pages via audit events. Accepts the unsaved editor state. */
  router.post({ path: `${P}/workflows/{id}/test`, validate: { params: idParam, body: anyObject } }, async (context, request, response) => {
    try {
      const body: any = request.body;
      const saved = request.params.id === 'draft' ? undefined : wf404(request.params.id);
      const draft = body.workflow ? workflowInput(body.workflow) : undefined;
      const wf = { ...(saved ?? { id: 'draft', version: 0, manual_minutes: 0 }), ...(draft ?? {}), id: saved?.id ?? 'draft', name: draft?.name || saved?.name || 'Draft workflow' } as any;
      const src = await resolveAlert(body);
      return response.ok({ body: await engine().startRun(wf, src, 'test', await userOf(context, request), { forceSimulate: true }) });
    } catch (e) { return fail(response, e); }
  });
  /** Manual run on a chosen alert, in the workflow's own containment mode. */
  router.post({ path: `${P}/workflows/{id}/run`, validate: { params: idParam, body: alertRef } }, async (context, request, response) => {
    try {
      const wf = wf404(request.params.id);
      const src = await resolveAlert(request.body);
      return response.ok({ body: await engine().startRun(wf, src, 'manual', await userOf(context, request)) });
    } catch (e) { return fail(response, e); }
  });

  // ---- runs --------------------------------------------------------------

  router.get({
    path: `${P}/runs`,
    validate: { query: schema.object({
      workflow_id: schema.maybe(schema.string()), status: schema.maybe(schema.string()), kind: schema.maybe(schema.string()),
      size: schema.number({ defaultValue: 50, min: 1, max: 500 }), from: schema.number({ defaultValue: 0, min: 0 }),
    }) },
  }, async (_c, request, response) => {
    try {
      const q = request.query;
      const filter: any[] = [];
      if (q.workflow_id) filter.push({ term: { workflow_id: q.workflow_id } });
      if (q.status) filter.push({ terms: { status: q.status.split(',') } });
      if (q.kind) filter.push({ terms: { 'trigger.kind': q.kind.split(',') } });
      const page = await engine().store.page<Run>(INDEX.runs, {
        query: { bool: { filter } }, sort: [{ started_at: 'desc' }], _source: { excludes: ['steps_snapshot', 'alert'] },
      }, q.size, q.from);
      return response.ok({ body: page });
    } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/runs/{id}`, validate: { params: idParam } }, async (_c, request, response) => {
    try {
      const run = await engine().store.get<Run>(INDEX.runs, request.params.id);
      if (!run) return response.notFound({ body: { message: 'Run not found' } });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });
  for (const action of ['approve', 'reject'] as const) {
    router.post({ path: `${P}/runs/{id}/${action}`, validate: { params: idParam, body: schema.object({ comment: schema.string({ defaultValue: '', maxLength: 2000 }) }) } }, async (context, request, response) => {
      try {
        const run = await engine().decide(request.params.id, action === 'approve' ? 'approved' : 'rejected', await userOf(context, request), request.body.comment || undefined);
        return response.ok({ body: run ?? { ok: true } });
      } catch (e) { return fail(response, e); }
    });
  }
  router.post({ path: `${P}/runs/{id}/cancel`, validate: { params: idParam } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().cancel(request.params.id, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/approvals`, validate: false }, async (_c, _r, response) => {
    try {
      const items = await engine().store.search<Run>(INDEX.runs, { query: { term: { status: 'awaiting_approval' } }, sort: [{ started_at: 'desc' }], _source: { excludes: ['steps_snapshot'] } }, 200);
      return response.ok({ body: items.filter((r) => !RUN_FINAL.includes(r.status)) });
    } catch (e) { return fail(response, e); }
  });

  // ---- settings ----------------------------------------------------------

  router.get({ path: `${P}/settings`, validate: false }, async (_c, _r, response) => {
    try { return response.ok({ body: { ...engine().getSettings(true), case_mode: engine().cases.mode(engine().getSettings(false)) } }); } catch (e) { return fail(response, e); }
  });
  router.put({ path: `${P}/settings`, validate: { body: anyObject } }, async (context, request, response) => {
    try {
      const b: any = request.body;
      const strs = (v: any) => (Array.isArray(v) ? v : String(v ?? '').split(/[\n,]/)).map((x: any) => String(x).trim()).filter(Boolean);
      const input: Partial<WorkflowSettings> = {};
      for (const k of ['paused', 'forward_events'] as const) if (k in b) input[k] = !!b[k];
      for (const k of ['poll_seconds', 'max_runs_per_hour', 'max_live_actions_per_hour'] as const) if (k in b) input[k] = Number(b[k]);
      for (const k of ['alerts_pattern', 'case_api_key', 'case_api_url', 'slack_webhook', 'teams_webhook', 'abuseipdb_key', 'virustotal_key'] as const) if (k in b) input[k] = String(b[k] ?? '').trim();
      for (const k of ['protected_ips', 'protected_accounts', 'protected_agents'] as const) if (k in b) input[k] = strs(b[k]);
      for (const k of ['slack_webhook', 'teams_webhook', 'case_api_url'] as const) {
        const v = input[k] as string | undefined;
        if (v && v !== '••••••••' && !/^https?:\/\//.test(v)) throw Object.assign(new Error(`${k} must be an http(s) URL`), { statusCode: 400 });
      }
      return response.ok({ body: await engine().saveSettings(input, await userOf(context, request)) });
    } catch (e) { return fail(response, e); }
  });
}
