import { schema } from '@osd/config-schema';
import type { IRouter, Logger, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import {
  AgentOption, API_BASE, Compliance, CveDetail, CveSummary, HostDetail, Overview, PatchHost, PatchJob, PatchSettings, PatchUpdate, SEVERITIES, Severity,
  VulnRow, zeroSev, DEFAULT_SETTINGS,
} from '../../common';
import type { Engine } from '../services/engine';
import type { JobService } from '../services/jobs';
import type { RemoteService } from '../services/remote';
import { INDEX, newId } from '../services/store';

export interface Services { engine: Engine; jobs: JobService; remote?: RemoteService }
interface Deps { router: IRouter; logger: Logger; svc: () => Services; writeRoles: string[] }

/** Caller's name for audit fields: the security plugin knows it, the request object doesn't. */
const userOf = async (context: any, request: OpenSearchDashboardsRequest): Promise<string> => {
  try {
    const { body } = await context.core.opensearch.client.asCurrentUser.transport.request({ method: 'GET', path: '/_plugins/_security/authinfo' });
    if ((body as any)?.user_name) return String((body as any).user_name);
  } catch { /* no security plugin */ }
  const h = request.headers as Record<string, any>;
  return String(h['x-proxy-user'] ?? 'dashboard-user');
};

const targetsSchema = schema.object({
  mode: schema.oneOf([schema.literal('all'), schema.literal('groups'), schema.literal('agents')]),
  groups: schema.arrayOf(schema.string(), { defaultValue: [] }),
  agents: schema.arrayOf(schema.string(), { defaultValue: [] }),
});
const selectionSchema = schema.object({
  mode: schema.oneOf([schema.literal('security'), schema.literal('all'), schema.literal('packages'), schema.literal('cves')]),
  packages: schema.arrayOf(schema.string({ maxLength: 300 }), { defaultValue: [], maxSize: 2000 }),
  cves: schema.arrayOf(schema.string({ maxLength: 40 }), { defaultValue: [], maxSize: 2000 }),
});
const rebootSchema = schema.oneOf([schema.literal('never'), schema.literal('if_required'), schema.literal('always')]);
const scheduleSchema = schema.object({
  type: schema.oneOf([schema.literal('manual'), schema.literal('once'), schema.literal('interval'), schema.literal('cron')]),
  at: schema.maybe(schema.string()),
  every_hours: schema.maybe(schema.number({ min: 1, max: 24 * 90 })),
  cron: schema.maybe(schema.string({ maxLength: 100 })),
});
const jobBody = schema.object({
  name: schema.string({ minLength: 1, maxLength: 200 }),
  description: schema.string({ defaultValue: '', maxLength: 2000 }),
  targets: targetsSchema,
  selection: selectionSchema,
  reboot: rebootSchema,
  schedule: scheduleSchema,
  enabled: schema.boolean({ defaultValue: true }),
});
const sevDays = schema.object({ Critical: schema.number({ min: 0 }), High: schema.number({ min: 0 }), Medium: schema.number({ min: 0 }), Low: schema.number({ min: 0 }), Untriaged: schema.number({ min: 0 }) });
const settingsBody = schema.object({
  vuln_pattern: schema.string({ minLength: 1, maxLength: 200 }),
  scan_enabled: schema.boolean(),
  scan_interval_hours: schema.number({ min: 1, max: 24 * 30 }),
  scan_refresh_index: schema.boolean(),
  scan_timeout_seconds: schema.number({ min: 60, max: 7200 }),
  apply_timeout_seconds: schema.number({ min: 60, max: 7200 }),
  sync_interval_minutes: schema.number({ min: 5, max: 1440 }),
  sla_days: sevDays,
  compliance: schema.object({ compliant: schema.number({ min: 1, max: 100 }), at_risk: schema.number({ min: 0, max: 99 }) }),
  reboot_grace_days: schema.number({ min: 0, max: 365 }),
  default_reboot: rebootSchema,
  excluded_packages: schema.arrayOf(schema.string({ maxLength: 300 }), { maxSize: 500 }),
  alert_to_wazuh: schema.boolean(),
});
const PACKAGE_RE = /^[A-Za-z0-9][A-Za-z0-9.+:~_{}-]*$/;

export function defineRoutes({ router, logger, svc, writeRoles }: Deps) {
  const P = API_BASE;
  const fail = (response: any, e: any) => {
    const status = e?.statusCode ?? e?.meta?.statusCode ?? 500;
    if (status >= 500) logger.error(`socblitzPatch: ${e?.message ?? e}`);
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
  const store = () => svc().engine.store;
  const badPackages = (list: string[]) => list.filter((p) => !PACKAGE_RE.test(p));

  // ---- status / overview ---------------------------------------------

  router.get({ path: `${P}/status`, validate: false }, async (context, request, response) => {
    try { return response.ok({ body: { ...svc().engine.status(), can_write: await canWrite(context) } }); } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/overview`, validate: false }, async (context, request, response) => {
    try {
      const { engine, jobs } = svc();
      const st = store();
      const hosts = await st.all<PatchHost>(INDEX.hosts, { match_all: {} });
      const compliance: Record<Compliance, number> = { compliant: 0, at_risk: 0, non_compliant: 0, unknown: 0 };
      let updates = 0; let security = 0; let withSec = 0; let reboot = 0; let scanned = 0;
      for (const h of hosts) {
        compliance[h.compliance]++;
        updates += h.updates_total; security += h.updates_security;
        if (h.updates_security) withSec++;
        if (h.reboot_required) reboot++;
        if (h.scanned_at) scanned++;
      }
      const sevAgg = await st.agg(INDEX.cves, { aggs: { s: { terms: { field: 'severity', size: 6 } }, overdue: { filter: { term: { overdue: true } } }, fixable: { filter: { range: { fixable_hosts: { gt: 0 } } } } } });
      const vulns = zeroSev();
      for (const b of sevAgg.s?.buckets ?? []) if (b.key in vulns) vulns[b.key as Severity] = b.doc_count;
      const top = await st.search<CveSummary>(INDEX.cves, { query: { match_all: {} }, sort: [{ hosts_count: 'desc' }, { score: { order: 'desc', missing: '_last' } }] }, 10);
      const pkgAgg = await st.agg(INDEX.cves, {
        aggs: { p: { terms: { field: 'packages', size: 10, order: { _count: 'desc' } }, aggs: { hosts: { cardinality: { field: 'hosts' } }, sev: { terms: { field: 'severity', size: 5 } } } } },
      });
      const rank: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Untriaged'];
      const top_packages = (pkgAgg.p?.buckets ?? []).map((b: any) => ({
        name: b.key, hosts: b.hosts?.value ?? 0, cves: b.doc_count,
        max_severity: rank.find((s) => (b.sev?.buckets ?? []).some((x: any) => x.key === s)) ?? 'Untriaged',
      }));
      const worst = [...hosts].filter((h) => h.compliance !== 'unknown').sort((a, b) => a.score - b.score).slice(0, 10);
      const body: Overview = {
        status: { ...engine.status(), can_write: await canWrite(context) },
        hosts: hosts.length, hosts_scanned: scanned, compliance, vulns, vulns_overdue: sevAgg.overdue?.doc_count ?? 0, vulns_fixable: sevAgg.fixable?.doc_count ?? 0,
        updates_pending: updates, updates_security: security, hosts_with_security_updates: withSec, hosts_reboot_pending: reboot,
        worst_hosts: worst, top_cves: top, top_packages, recent_runs: await jobs.listRuns({ limit: 8 }), trend: await engine.vulns.trend(30).catch(() => []),
      };
      return response.ok({ body });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/sync`, validate: false }, async (context, request, response) => {
    try {
      const { engine } = svc();
      engine.sync().catch((e) => logger.warn(`socblitzPatch: manual sync failed: ${e?.message ?? e}`));
      return response.ok({ body: engine.status() });
    } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/agents`, validate: false }, async (context, request, response) => {
    try {
      const endpoints = await svc().engine.endpoints();
      const agents: AgentOption[] = [...endpoints.values()].map((e) => ({ id: e.agent.id, name: e.agent.name, os: e.os, groups: e.agent.group ?? [], status: e.client ? (e.client.online ? 'online' : 'offline') : 'no-client' }));
      const groups: Record<string, number> = {};
      for (const a of agents) for (const g of a.groups) groups[g] = (groups[g] ?? 0) + 1;
      return response.ok({ body: { agents, groups: Object.entries(groups).map(([name, count]) => ({ name, count })).sort((a, b) => a.name.localeCompare(b.name)) } });
    } catch (e) { return fail(response, e); }
  });

  // ---- hosts ----------------------------------------------------------

  router.get({ path: `${P}/hosts`, validate: false }, async (context, request, response) => {
    try {
      const hosts = await store().all<PatchHost>(INDEX.hosts, { match_all: {} });
      return response.ok({ body: hosts.sort((a, b) => a.score - b.score || a.agent_name.localeCompare(b.agent_name)) });
    } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/hosts/{id}`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const { engine, jobs } = svc();
      const st = store();
      const host = await st.get<PatchHost>(INDEX.hosts, request.params.id);
      if (!host) return response.notFound({ body: { message: `No host with agent id ${request.params.id} (the engine has not synced it yet)` } });
      const updates = (await st.all<PatchUpdate>(INDEX.updates, { term: { agent_id: host.id } })).sort((a, b) => Number(b.security) - Number(a.security) || (a.title ?? a.name).localeCompare(b.title ?? b.name));
      const byPkg = new Map(updates.map((u) => [u.name, u]));
      const vulns: VulnRow[] = (await engine.vulns.rowsForHost(host.id).catch((): VulnRow[] => [])).map((v) => ({ ...v, fix_available: byPkg.has(v.package), candidate: byPkg.get(v.package)?.candidate }));
      const body: HostDetail = { host, updates, vulns, runs: await jobs.listRuns({ agentId: host.id, limit: 30 }) };
      return response.ok({ body });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/hosts/{id}/scan`, validate: { params: schema.object({ id: schema.string() }), body: schema.nullable(schema.object({ refresh: schema.boolean({ defaultValue: true }) })) } }, async (context, request, response) => {
    try {
      const run = await svc().jobs.startRun({ kind: 'scan', targets: { mode: 'agents', agents: [request.params.id], groups: [] }, trigger: 'manual', startedBy: await userOf(context, request), refresh: request.body?.refresh ?? true });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/hosts/{id}/patch`, validate: { params: schema.object({ id: schema.string() }), body: schema.object({ selection: selectionSchema, reboot: schema.maybe(rebootSchema) }) } }, async (context, request, response) => {
    try {
      const bad = badPackages(request.body.selection.packages);
      if (bad.length) return response.badRequest({ body: { message: `Invalid package name(s): ${bad.slice(0, 5).join(', ')}` } });
      const run = await svc().jobs.startRun({ kind: 'patch', targets: { mode: 'agents', agents: [request.params.id], groups: [] }, selection: request.body.selection, reboot: request.body.reboot, trigger: 'manual', startedBy: await userOf(context, request) });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/hosts/{id}/reboot`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const run = await svc().jobs.startRun({ kind: 'reboot', targets: { mode: 'agents', agents: [request.params.id], groups: [] }, trigger: 'manual', startedBy: await userOf(context, request) });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  // ---- CVEs -----------------------------------------------------------

  router.get({
    path: `${P}/cves`,
    validate: {
      query: schema.object({
        severity: schema.maybe(schema.string()), q: schema.maybe(schema.string({ maxLength: 200 })), host: schema.maybe(schema.string()), package: schema.maybe(schema.string()),
        overdue: schema.maybe(schema.boolean()), fixable: schema.maybe(schema.boolean()),
        page: schema.number({ defaultValue: 0, min: 0 }), size: schema.number({ defaultValue: 50, min: 1, max: 500 }),
        sort: schema.string({ defaultValue: 'severity' }), dir: schema.oneOf([schema.literal('asc'), schema.literal('desc')], { defaultValue: 'desc' }),
      }),
    },
  }, async (context, request, response) => {
    try {
      const q = request.query;
      const filter: any[] = [];
      if (q.severity) filter.push({ terms: { severity: q.severity.split(',').filter((s) => SEVERITIES.includes(s as Severity)) } });
      if (q.host) filter.push({ term: { hosts: q.host } });
      if (q.package) filter.push({ term: { packages: q.package } });
      if (q.overdue !== undefined) filter.push({ term: { overdue: q.overdue } });
      if (q.fixable === true) filter.push({ range: { fixable_hosts: { gt: 0 } } });
      if (q.fixable === false) filter.push({ term: { fixable_hosts: 0 } });
      if (q.q) filter.push({ bool: { should: [{ wildcard: { id: { value: `*${q.q.toUpperCase()}*` } } }, { wildcard: { packages: { value: `*${q.q.toLowerCase()}*` } } }, { match: { description: { query: q.q, operator: 'and' } } }], minimum_should_match: 1 } });
      const dir = q.dir;
      const sort: any[] = q.sort === 'severity'
        ? [{ _script: { type: 'number', script: { source: "def m = ['Critical':0,'High':1,'Medium':2,'Low':3,'Untriaged':4]; m.containsKey(doc['severity'].value) ? m[doc['severity'].value] : 5" }, order: dir === 'desc' ? 'asc' : 'desc' } }, { score: { order: 'desc', missing: '_last' } }, { hosts_count: 'desc' }]
        : [{ [q.sort]: { order: dir, missing: '_last' } }];
      const r = await store().page<CveSummary>(INDEX.cves, { query: filter.length ? { bool: { filter } } : { match_all: {} }, sort }, q.size, q.page * q.size);
      return response.ok({ body: r });
    } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/cves/{id}`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const { engine } = svc();
      const cve = await store().get<CveSummary>(INDEX.cves, request.params.id.toUpperCase());
      if (!cve) return response.notFound({ body: { message: `${request.params.id} is not in the current vulnerability picture` } });
      const rows = await engine.vulns.rowsForCve(cve.id);
      const updates = await store().all<PatchUpdate>(INDEX.updates, { bool: { filter: [{ terms: { agent_id: cve.hosts } }, { terms: { name: cve.packages } }] } }, ['agent_id', 'name', 'candidate']);
      const key = new Map(updates.map((u) => [`${u.agent_id}:${u.name}`, u.candidate]));
      const body: CveDetail = { cve, rows: rows.map((r) => ({ ...r, fix_available: key.has(`${r.agent_id}:${r.package}`), candidate: key.get(`${r.agent_id}:${r.package}`) })) };
      return response.ok({ body });
    } catch (e) { return fail(response, e); }
  });

  // ---- updates --------------------------------------------------------

  router.get({
    path: `${P}/updates`,
    validate: {
      query: schema.object({
        host: schema.maybe(schema.string()), os: schema.maybe(schema.string()), security: schema.maybe(schema.boolean()), q: schema.maybe(schema.string({ maxLength: 200 })),
        excluded: schema.maybe(schema.boolean()), page: schema.number({ defaultValue: 0, min: 0 }), size: schema.number({ defaultValue: 50, min: 1, max: 500 }),
        sort: schema.string({ defaultValue: 'security' }), dir: schema.oneOf([schema.literal('asc'), schema.literal('desc')], { defaultValue: 'desc' }),
      }),
    },
  }, async (context, request, response) => {
    try {
      const q = request.query;
      const filter: any[] = [];
      if (q.host) filter.push({ term: { agent_id: q.host } });
      if (q.os) filter.push({ term: { os: q.os } });
      if (q.security !== undefined) filter.push({ term: { security: q.security } });
      if (q.excluded !== undefined) filter.push(q.excluded ? { term: { excluded: true } } : { bool: { must_not: { term: { excluded: true } } } });
      if (q.q) filter.push({ bool: { should: [{ wildcard: { name: { value: `*${q.q.toLowerCase()}*` } } }, { match: { title: { query: q.q, operator: 'and' } } }, { term: { kb: q.q.toUpperCase() } }, { term: { cves: q.q.toUpperCase() } }, { term: { agent_name: q.q } }], minimum_should_match: 1 } });
      const sort: any[] = q.sort === 'security' ? [{ security: 'desc' }, { max_severity: { order: 'asc', missing: '_last' } }, { name: 'asc' }] : [{ [q.sort]: { order: q.dir, missing: '_last' } }];
      const r = await store().page<PatchUpdate>(INDEX.updates, { query: filter.length ? { bool: { filter } } : { match_all: {} }, sort }, q.size, q.page * q.size);
      // fleet-wide rollup by package for the same filter (top 200)
      const agg = await store().agg(INDEX.updates, { query: filter.length ? { bool: { filter } } : { match_all: {} }, aggs: { p: { terms: { field: 'name', size: 200, order: { _count: 'desc' } }, aggs: { sec: { filter: { term: { security: true } } }, title: { terms: { field: 'title.keyword', size: 1 } }, cves: { cardinality: { field: 'cves' } } } } } });
      const packages = (agg.p?.buckets ?? []).map((b: any) => ({ name: b.key, title: b.title?.buckets?.[0]?.key, hosts: b.doc_count, security: b.sec?.doc_count > 0, cves: b.cves?.value ?? 0 }));
      return response.ok({ body: { ...r, packages } });
    } catch (e) { return fail(response, e); }
  });

  router.put({ path: `${P}/updates/{id}/exclude`, validate: { params: schema.object({ id: schema.string() }), body: schema.object({ excluded: schema.boolean(), note: schema.string({ defaultValue: '', maxLength: 500 }) }) } }, async (context, request, response) => {
    try {
      const u = await store().get<PatchUpdate>(INDEX.updates, request.params.id);
      if (!u) return response.notFound({ body: { message: 'update row not found (re-scan the host)' } });
      const user = await userOf(context, request);
      const next: PatchUpdate = { ...u, excluded: request.body.excluded || undefined, excluded_by: request.body.excluded ? user : undefined, excluded_note: request.body.excluded ? request.body.note : undefined };
      await store().put(INDEX.updates, next);
      return response.ok({ body: next });
    } catch (e) { return fail(response, e); }
  });

  // ---- ad-hoc runs ----------------------------------------------------

  router.post({ path: `${P}/patch`, validate: { body: schema.object({ targets: targetsSchema, selection: selectionSchema, reboot: schema.maybe(rebootSchema) }) } }, async (context, request, response) => {
    try {
      const bad = badPackages(request.body.selection.packages);
      if (bad.length) return response.badRequest({ body: { message: `Invalid package name(s): ${bad.slice(0, 5).join(', ')}` } });
      const run = await svc().jobs.startRun({ kind: 'patch', targets: request.body.targets, selection: request.body.selection, reboot: request.body.reboot, trigger: 'manual', startedBy: await userOf(context, request) });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/scan`, validate: { body: schema.nullable(schema.object({ targets: schema.maybe(targetsSchema), refresh: schema.boolean({ defaultValue: true }) })) } }, async (context, request, response) => {
    try {
      const { engine, jobs } = svc();
      if (engine.scanning) return response.customError({ statusCode: 409, body: { message: 'A fleet scan is already running' } });
      const run = await jobs.startRun({ kind: 'scan', targets: request.body?.targets ?? { mode: 'all', groups: [], agents: [] }, trigger: 'manual', startedBy: await userOf(context, request), refresh: request.body?.refresh ?? true });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/reboot`, validate: { body: schema.object({ targets: targetsSchema }) } }, async (context, request, response) => {
    try {
      const run = await svc().jobs.startRun({ kind: 'reboot', targets: request.body.targets, trigger: 'manual', startedBy: await userOf(context, request) });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  // ---- jobs -----------------------------------------------------------

  router.get({ path: `${P}/jobs`, validate: false }, async (context, request, response) => {
    try { return response.ok({ body: await svc().jobs.listJobs() }); } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/jobs`, validate: { body: jobBody } }, async (context, request, response) => {
    try {
      const bad = badPackages(request.body.selection.packages);
      if (bad.length) return response.badRequest({ body: { message: `Invalid package name(s): ${bad.slice(0, 5).join(', ')}` } });
      const ts = new Date().toISOString();
      const job: PatchJob = { id: newId(), ...request.body, created_at: ts, updated_at: ts, created_by: await userOf(context, request) };
      return response.ok({ body: await svc().jobs.saveJob(job) });
    } catch (e) { return fail(response, e); }
  });

  router.put({ path: `${P}/jobs/{id}`, validate: { params: schema.object({ id: schema.string() }), body: jobBody } }, async (context, request, response) => {
    try {
      const { jobs } = svc();
      const prev = await jobs.getJob(request.params.id);
      if (!prev) return response.notFound({ body: { message: 'job not found' } });
      const bad = badPackages(request.body.selection.packages);
      if (bad.length) return response.badRequest({ body: { message: `Invalid package name(s): ${bad.slice(0, 5).join(', ')}` } });
      return response.ok({ body: await jobs.saveJob({ ...prev, ...request.body, updated_at: new Date().toISOString() }) });
    } catch (e) { return fail(response, e); }
  });

  router.delete({ path: `${P}/jobs/{id}`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try { await svc().jobs.deleteJob(request.params.id); return response.ok({ body: { ok: true } }); } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/jobs/{id}/run`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const { jobs } = svc();
      const job = await jobs.getJob(request.params.id);
      if (!job) return response.notFound({ body: { message: 'job not found' } });
      const run = await jobs.startRun({ kind: 'patch', job, targets: job.targets, selection: job.selection, reboot: job.reboot, trigger: 'manual', startedBy: await userOf(context, request) });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  // ---- runs -----------------------------------------------------------

  router.get({ path: `${P}/runs`, validate: { query: schema.object({ job_id: schema.maybe(schema.string()), agent_id: schema.maybe(schema.string()), kind: schema.maybe(schema.string()), limit: schema.number({ defaultValue: 100, min: 1, max: 500 }) }) } }, async (context, request, response) => {
    try {
      const q = request.query;
      return response.ok({ body: await svc().jobs.listRuns({ jobId: q.job_id, agentId: q.agent_id, kind: q.kind as any, limit: q.limit }) });
    } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/runs/{id}`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const run = await svc().jobs.getRun(request.params.id);
      if (!run) return response.notFound({ body: { message: 'run not found' } });
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/runs/{id}/cancel`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const ok = svc().jobs.cancelRun(request.params.id);
      return ok ? response.ok({ body: { ok } }) : response.customError({ statusCode: 409, body: { message: 'That run is not running on this node (finished, or started by another dashboard node)' } });
    } catch (e) { return fail(response, e); }
  });

  // ---- settings -------------------------------------------------------

  router.get({ path: `${P}/settings`, validate: false }, async (context, request, response) => {
    try { return response.ok({ body: await svc().engine.settings() }); } catch (e) { return fail(response, e); }
  });

  router.put({ path: `${P}/settings`, validate: { body: settingsBody } }, async (context, request, response) => {
    try {
      const b = request.body;
      if (b.compliance.at_risk >= b.compliance.compliant) return response.badRequest({ body: { message: 'the at-risk threshold must be below the compliant threshold' } });
      for (const p of b.excluded_packages) { try { new RegExp(p); } catch { return response.badRequest({ body: { message: `"${p}" is not a valid pattern` } }); } }
      const s: PatchSettings = { ...DEFAULT_SETTINGS, ...b, id: 'settings', updated_at: new Date().toISOString(), updated_by: await userOf(context, request) };
      return response.ok({ body: await svc().engine.saveSettings(s) });
    } catch (e) { return fail(response, e); }
  });
}
