import { schema } from '@osd/config-schema';
import type { IRouter, Logger, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import { AnalystSettings, API_BASE, Classification, SEVERITIES } from '../../common';
import type { Engine } from '../services/engine';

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
const LABELS: Classification[] = ['true_positive', 'suspicious', 'benign', 'false_positive'];
const lines = (v: any) => (Array.isArray(v) ? v : String(v ?? '').split(/[\n,]/)).map((x: any) => String(x).trim()).filter(Boolean);

/** Only the editable settings, typed; id / updated_* are server-owned. */
const settingsInput = (b: any): Partial<AnalystSettings> => {
  const out: Partial<AnalystSettings> = {};
  const str = (k: keyof AnalystSettings, max = 4000) => { if (b[k] !== undefined) (out as any)[k] = String(b[k]).slice(0, max); };
  const num = (k: keyof AnalystSettings) => { if (b[k] !== undefined) (out as any)[k] = Number(b[k]); };
  const bool = (k: keyof AnalystSettings) => { if (b[k] !== undefined) (out as any)[k] = !!b[k]; };
  const list = (k: keyof AnalystSettings) => { if (b[k] !== undefined) (out as any)[k] = lines(b[k]).slice(0, 200); };
  bool('enabled'); bool('email_enabled'); bool('forward_events'); bool('investigate_enabled');
  if (b.response_mode !== undefined) out.response_mode = ['off', 'propose', 'auto_low_risk'].includes(b.response_mode) ? b.response_mode : 'propose';
  if (b.response_containment !== undefined) out.response_containment = b.response_containment === 'live' ? 'live' : 'simulate';
  if (b.investigate_min_severity !== undefined) out.investigate_min_severity = SEVERITIES.includes(b.investigate_min_severity) ? b.investigate_min_severity : 'medium';
  str('investigate_model', 100); num('investigate_max_tool_calls');
  if (b.mode !== undefined) out.mode = b.mode === 'shadow' ? 'shadow' : 'active';
  if (b.effort !== undefined) out.effort = ['low', 'medium', 'high', 'xhigh', 'max'].includes(b.effort) ? b.effort : 'medium';
  str('anthropic_api_key', 300); str('model', 100); str('email_signature', 1000); str('case_assignee', 200); str('soc_context', 8000);
  str('alerts_pattern', 300); str('abuseipdb_key', 300); str('virustotal_key', 300);
  for (const k of ['min_level', 'never_close_level', 'group_window_min', 'close_confidence', 'escalate_confidence', 'precedent_hours', 'max_triage_per_hour', 'daily_budget_usd', 'concurrency', 'max_tool_calls', 'poll_seconds'] as const) num(k);
  list('ignore_rule_ids'); list('ignore_groups'); list('email_cc'); list('fallback_emails');
  return out;
};

export function defineRoutes({ router, logger, engine, writeRoles }: Deps) {
  const P = API_BASE;
  const fail = (response: any, e: any) => {
    const status = e?.statusCode ?? e?.meta?.statusCode ?? 500;
    if (status >= 500) logger.error(`socblitzAnalyst: ${e?.message ?? e}`);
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

  // ---- status / overview -------------------------------------------------

  router.get({ path: `${P}/status`, validate: false }, async (context, _req, response) => {
    try { return response.ok({ body: { ...(await engine().status()), can_write: await canWrite(context) } }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/overview`, validate: false }, async (_c, _r, response) => {
    try { return response.ok({ body: await engine().overview() }); } catch (e) { return fail(response, e); }
  });

  // ---- incidents ---------------------------------------------------------

  router.get({
    path: `${P}/incidents`,
    validate: {
      query: schema.object({
        status: schema.maybe(schema.string({ maxLength: 200 })), classification: schema.maybe(schema.string({ maxLength: 200 })),
        client: schema.maybe(schema.string({ maxLength: 200 })), search: schema.maybe(schema.string({ maxLength: 500 })), pending: schema.maybe(schema.boolean()),
        size: schema.number({ defaultValue: 25, min: 1, max: 200 }), from: schema.number({ defaultValue: 0, min: 0, max: 10000 }),
      }),
    },
  }, async (_c, request, response) => {
    try { return response.ok({ body: await engine().listIncidents(request.query as any) }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/incidents/{id}`, validate: { params: idParam } }, async (_c, request, response) => {
    try { return response.ok({ body: await engine().getIncident(request.params.id) }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/incidents/{id}/email`, validate: { params: idParam } }, async (_c, request, response) => {
    try { return response.ok({ body: engine().emailPreview(await engine().getIncident(request.params.id)) }); } catch (e) { return fail(response, e); }
  });
  router.post({
    path: `${P}/incidents/{id}/feedback`,
    validate: { params: idParam, body: schema.object({ label: schema.oneOf(LABELS.map((l) => schema.literal(l)) as any), comment: schema.string({ defaultValue: '', maxLength: 2000 }) }) },
  }, async (context, request, response) => {
    try {
      const b: any = request.body;
      return response.ok({ body: await engine().feedback(request.params.id, b.label, b.comment, await userOf(context, request)) });
    } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/incidents/{id}/retriage`, validate: { params: idParam } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().retriage(request.params.id, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/incidents/{id}/investigate`, validate: { params: idParam } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().investigateNow(request.params.id, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.post({
    path: `${P}/incidents/{id}/response/{action}`,
    validate: {
      params: schema.object({ id: schema.string({ minLength: 1, maxLength: 64 }), action: schema.string({ minLength: 1, maxLength: 64 }) }),
      body: schema.object({ decision: schema.oneOf([schema.literal('approved'), schema.literal('rejected')]), comment: schema.string({ defaultValue: '', maxLength: 2000 }) }),
    },
  }, async (context, request, response) => {
    try {
      const b: any = request.body;
      const p: any = request.params;
      return response.ok({ body: await engine().decideResponse(p.id, p.action, b.decision, b.comment, await userOf(context, request)) });
    } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/incidents/{id}/email`, validate: { params: idParam } }, async (_c, request, response) => {
    try { return response.ok({ body: await engine().resendEmail(request.params.id) }); } catch (e) { return fail(response, e); }
  });

  // ---- clients -----------------------------------------------------------

  const clientBody = schema.object({
    name: schema.string({ maxLength: 200 }),
    emails: schema.arrayOf(schema.string({ maxLength: 300 }), { defaultValue: [], maxSize: 20 }),
    agents: schema.arrayOf(schema.string({ maxLength: 200 }), { defaultValue: [], maxSize: 500 }),
    groups: schema.arrayOf(schema.string({ maxLength: 200 }), { defaultValue: [], maxSize: 50 }),
    min_email_severity: schema.oneOf(SEVERITIES.map((x) => schema.literal(x)) as any, { defaultValue: 'medium' }),
    notes: schema.string({ defaultValue: '', maxLength: 4000 }),
    enabled: schema.boolean({ defaultValue: true }),
  }, { unknowns: 'ignore' });
  router.get({ path: `${P}/clients`, validate: false }, async (_c, _r, response) => {
    try { return response.ok({ body: engine().listClients() }); } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/clients`, validate: { body: clientBody } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().saveClient(undefined, request.body as any, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.put({ path: `${P}/clients/{id}`, validate: { params: idParam, body: clientBody } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().saveClient(request.params.id, request.body as any, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.delete({ path: `${P}/clients/{id}`, validate: { params: idParam } }, async (_c, request, response) => {
    try { await engine().deleteClient(request.params.id); return response.ok({ body: { ok: true } }); } catch (e) { return fail(response, e); }
  });
  router.get({ path: `${P}/agents`, validate: false }, async (_c, _r, response) => {
    try {
      const e = engine();
      const agents = await e.agents();
      const out = await Promise.all(agents.map(async (a) => ({ id: a.id, name: a.name, ip: a.ip, status: a.status, groups: a.group ?? [], client: (await e.clientOf(a))?.name })));
      return response.ok({ body: out });
    } catch (e) { return fail(response, e); }
  });

  // ---- settings ----------------------------------------------------------

  router.get({ path: `${P}/settings`, validate: false }, async (_c, _r, response) => {
    try { return response.ok({ body: engine().getSettings() }); } catch (e) { return fail(response, e); }
  });
  router.put({ path: `${P}/settings`, validate: { body: anyObject } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().saveSettings(settingsInput(request.body), await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/settings/test-model`, validate: { body: anyObject } }, async (_c, request, response) => {
    try { return response.ok({ body: await engine().testConnection(request.body as any) }); } catch (e) { return fail(response, e); }
  });
  router.post({ path: `${P}/settings/test-email`, validate: { body: schema.object({ to: schema.string({ maxLength: 300 }) }) } }, async (context, request, response) => {
    try { return response.ok({ body: await engine().testEmail((request.body as any).to, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
  });
}
