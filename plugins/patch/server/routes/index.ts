import { schema } from '@osd/config-schema';
import type { IRouter, Logger, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import {
  AgentOption, API_BASE, Compliance, CveDetail, CveSummary, HostDetail, Overview, PatchHost, PatchJob, PatchSettings, PatchUpdate, SEVERITIES, Severity,
  VulnRow, zeroSev, DEFAULT_SETTINGS, FindingException, exceptionActive, PRIORITIES, Priority, zeroPrio, Remediation, PostureSnapshot, Reports, ExceptionType,
} from '../../common';
import { Scope } from '../services/vulns';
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
  mode: schema.oneOf([schema.literal('security'), schema.literal('all'), schema.literal('packages'), schema.literal('cves'), schema.literal('risk')]),
  packages: schema.arrayOf(schema.string({ maxLength: 300 }), { defaultValue: [], maxSize: 2000 }),
  cves: schema.arrayOf(schema.string({ maxLength: 40 }), { defaultValue: [], maxSize: 2000 }),
  min_priority: schema.maybe(schema.oneOf([schema.literal('P1'), schema.literal('P2'), schema.literal('P3'), schema.literal('P4')])),
  kev_only: schema.maybe(schema.boolean()),
});
const rebootSchema = schema.oneOf([schema.literal('never'), schema.literal('if_required'), schema.literal('always')]);
const scheduleSchema = schema.object({
  type: schema.oneOf([schema.literal('manual'), schema.literal('once'), schema.literal('interval'), schema.literal('cron')]),
  at: schema.maybe(schema.string()),
  every_hours: schema.maybe(schema.number({ min: 1, max: 24 * 90 })),
  cron: schema.maybe(schema.string({ maxLength: 100 })),
});
const rolloutSchema = schema.object({
  enabled: schema.boolean(),
  rings: schema.arrayOf(schema.object({ name: schema.string({ maxLength: 100, defaultValue: '' }), targets: targetsSchema }), { maxSize: 10, defaultValue: [] }),
  soak_hours: schema.number({ min: 0, max: 24 * 30, defaultValue: 24 }),
  min_success_pct: schema.number({ min: 0, max: 100, defaultValue: 90 }),
  approve_tested_only: schema.boolean({ defaultValue: true }),
});
const jobBody = schema.object({
  name: schema.string({ minLength: 1, maxLength: 200 }),
  description: schema.string({ defaultValue: '', maxLength: 2000 }),
  targets: targetsSchema,
  selection: selectionSchema,
  reboot: rebootSchema,
  schedule: scheduleSchema,
  enabled: schema.boolean({ defaultValue: true }),
  rollout: schema.maybe(rolloutSchema),
});
const exceptionBody = schema.object({
  cves: schema.arrayOf(schema.string({ maxLength: 40 }), { minSize: 1, maxSize: 500 }),
  agent_id: schema.maybe(schema.string({ maxLength: 20 })),
  package: schema.maybe(schema.string({ maxLength: 300 })),
  type: schema.oneOf([schema.literal('risk_accepted'), schema.literal('false_positive'), schema.literal('mitigated')]),
  reason: schema.string({ minLength: 5, maxLength: 2000 }),
  expires_at: schema.maybe(schema.string({ maxLength: 40 })),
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
  ignore_inactive_kernels: schema.boolean({ defaultValue: true }),
  intel_enabled: schema.boolean({ defaultValue: true }),
  kev_sla_days: schema.number({ min: 0, max: 365, defaultValue: 14 }),
  group_criticality: schema.recordOf(schema.string({ maxLength: 200 }), schema.number({ min: 1, max: 5 }), { defaultValue: {} }),
  exception_max_days: schema.number({ min: 0, max: 3650, defaultValue: 180 }),
});
const PACKAGE_RE = /^[A-Za-z0-9][A-Za-z0-9.+:~_{}-]*$/;

/** Annotate detector rows with what the engine knows: inactive kernel, reboot fix, exception, intel, priority. */
async function enrichRows(rows: VulnRow[], svc: Services, updates: Map<string, string | undefined>): Promise<VulnRow[]> {
  const { engine } = svc;
  const scope: Scope = engine.lastScope;
  const exceptions = (await engine.exceptions()).filter((e) => exceptionActive(e));
  const ids = [...new Set(rows.map((r) => r.cve))];
  const cves = new Map<string, CveSummary>();
  for (let i = 0; i < ids.length; i += 5000) {
    for (const c of await engine.store.all<CveSummary>(INDEX.cves, { ids: { values: ids.slice(i, i + 5000) } }, ['id', 'kev', 'epss', 'priority', 'risk'])) cves.set(c.id, c);
  }
  return rows.map((r) => {
    const k = scope.kernels.get(r.agent_id);
    const inactive = Boolean(k?.inactive.some((p) => p.name === r.package && (!p.version || !r.version || p.version === r.version)));
    const exc = exceptions.find((e) => e.cve === r.cve && (!e.agent_id || e.agent_id === r.agent_id) && (!e.package || e.package === r.package));
    const c = cves.get(r.cve);
    const key = `${r.agent_id}:${r.package}`;
    return {
      ...r, fix_available: updates.has(key), candidate: updates.get(key), inactive_kernel: inactive || undefined,
      fixed_by_reboot: !inactive && k?.running_pkg === r.package && engine.lastRebootFix.get(r.agent_id)?.has(r.cve) ? true : undefined,
      exception: exc?.type, kev: c?.kev, epss: c?.epss, priority: inactive ? undefined : c?.priority, risk: inactive ? undefined : c?.risk,
    };
  });
}

const csvCell = (v: unknown) => { const t = v === undefined || v === null ? '' : String(v); return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t; };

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
      const topRisks = await st.search<CveSummary>(INDEX.cves, { query: { bool: { must_not: { term: { status: 'excepted' } } } }, sort: [{ risk: { order: 'desc', missing: '_last', unmapped_type: 'float' } }, { hosts_count: 'desc' }] }, 10);
      const prioAgg = await st.agg(INDEX.cves, { query: { bool: { must_not: { term: { status: 'excepted' } } } }, aggs: { p: { terms: { field: 'priority', size: 5 } }, kev: { filter: { term: { kev: true } }, aggs: { h: { cardinality: { field: 'hosts' } } } } } });
      const priority = zeroPrio();
      for (const b of prioAgg.p?.buckets ?? []) if (b.key in priority) priority[b.key as Priority] = b.doc_count;
      const rollouts = (await jobs.listJobs()).filter((j) => j.rollout_state && ['running', 'soaking', 'halted'].includes(j.rollout_state.status)).map((j) => ({ job_id: j.id, job_name: j.name, state: j.rollout_state!, rings: j.rollout?.rings.length ?? 0 }));
      const pkgAgg = await st.agg(INDEX.cves, {
        aggs: { p: { terms: { field: 'packages', size: 10, order: { _count: 'desc' } }, aggs: { hosts: { cardinality: { field: 'hosts' } }, sev: { terms: { field: 'severity', size: 5 } } } } },
      });
      const rank: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Untriaged'];
      const top_packages = (pkgAgg.p?.buckets ?? []).map((b: any) => ({
        name: b.key, hosts: b.hosts?.value ?? 0, cves: b.doc_count,
        max_severity: rank.find((s) => (b.sev?.buckets ?? []).some((x: any) => x.key === s)) ?? 'Untriaged',
      }));
      const worst = [...hosts].filter((h) => h.compliance !== 'unknown').sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0) || a.score - b.score).slice(0, 10);
      const sum = (f: (h: PatchHost) => number | undefined) => hosts.reduce((a, h) => a + (f(h) ?? 0), 0);
      const body: Overview = {
        status: { ...engine.status(), can_write: await canWrite(context) },
        hosts: hosts.length, hosts_scanned: scanned, compliance, vulns, vulns_overdue: sevAgg.overdue?.doc_count ?? 0, vulns_fixable: sevAgg.fixable?.doc_count ?? 0,
        updates_pending: updates, updates_security: security, hosts_with_security_updates: withSec, hosts_reboot_pending: reboot,
        worst_hosts: worst, top_cves: top, top_packages, recent_runs: await jobs.listRuns({ limit: 8 }), trend: await engine.vulns.trend(30, engine.lastScope).catch(() => []),
        priority, kev_cves: prioAgg.kev?.doc_count ?? 0, kev_hosts: prioAgg.kev?.h?.value ?? 0, fixed_by_reboot: sum((h) => h.vulns_fixed_by_reboot), inactive_kernel: sum((h) => h.vulns_inactive_kernel),
        fix_not_offered: sum((h) => (h.vulns_fix_not_offered ?? 0) + (h.vulns_fix_esm ?? 0)), excepted: sum((h) => h.vulns_excepted),
        fleet_risk: hosts.length ? Math.round(sum((h) => h.risk) / hosts.length) : 0, top_risks: topRisks, intel: engine.intel.status(), rollouts,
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
      const upd = new Map(updates.map((u) => [`${host.id}:${u.name}`, u.candidate]));
      const vulns: VulnRow[] = await enrichRows(await engine.vulns.rowsForHost(host.id).catch((): VulnRow[] => []), svc(), upd);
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
        kev: schema.maybe(schema.boolean()), priority: schema.maybe(schema.string()), status: schema.maybe(schema.string()), reboot: schema.maybe(schema.boolean()),
        page: schema.number({ defaultValue: 0, min: 0 }), size: schema.number({ defaultValue: 50, min: 1, max: 500 }),
        sort: schema.string({ defaultValue: 'risk' }), dir: schema.oneOf([schema.literal('asc'), schema.literal('desc')], { defaultValue: 'desc' }),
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
      if (q.kev === true) filter.push({ term: { kev: true } });
      if (q.reboot === true) filter.push({ range: { reboot_fix_hosts: { gt: 0 } } });
      if (q.priority) filter.push({ terms: { priority: q.priority.split(',').filter((p) => PRIORITIES.includes(p as Priority)) } });
      if (q.status) filter.push({ terms: { status: q.status.split(',') } });
      const mustNot = q.status ? [] : [{ term: { status: 'excepted' } }];   // excepted CVEs only when asked for
      if (q.q) filter.push({ bool: { should: [{ wildcard: { id: { value: `*${q.q.toUpperCase()}*` } } }, { wildcard: { packages: { value: `*${q.q.toLowerCase()}*` } } }, { match: { description: { query: q.q, operator: 'and' } } }], minimum_should_match: 1 } });
      const dir = q.dir;
      const sort: any[] = q.sort === 'severity'
        ? [{ _script: { type: 'number', script: { source: "def m = ['Critical':0,'High':1,'Medium':2,'Low':3,'Untriaged':4]; m.containsKey(doc['severity'].value) ? m[doc['severity'].value] : 5" }, order: dir === 'desc' ? 'asc' : 'desc' } }, { score: { order: 'desc', missing: '_last' } }, { hosts_count: 'desc' }]
        : q.sort === 'risk' ? [{ risk: { order: dir, missing: '_last', unmapped_type: 'float' } }, { hosts_count: 'desc' }]
        : [{ [q.sort]: { order: dir, missing: '_last', unmapped_type: 'keyword' } }];
      const r = await store().page<CveSummary>(INDEX.cves, { query: { bool: { filter, must_not: mustNot } }, sort }, q.size, q.page * q.size);
      return response.ok({ body: r });
    } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/cves/{id}`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try {
      const { engine } = svc();
      const cve = await store().get<CveSummary>(INDEX.cves, request.params.id.toUpperCase());
      if (!cve) return response.notFound({ body: { message: `${request.params.id} is not in the current vulnerability picture` } });
      const rows = await engine.vulns.rowsForCve(cve.id);
      const updates = await store().all<PatchUpdate>(INDEX.updates, { bool: { filter: [{ terms: { agent_id: cve.hosts.length ? cve.hosts : ['-'] } }, { terms: { name: cve.packages.length ? cve.packages : ['-'] } }] } }, ['agent_id', 'name', 'candidate']);
      const key = new Map(updates.map((u) => [`${u.agent_id}:${u.name}`, u.candidate]));
      const intel = engine.intel.get(cve.id);
      const exceptions = (await engine.exceptions()).filter((e) => e.cve === cve.id);
      const body: CveDetail & { intel?: any; exceptions: FindingException[] } = { cve, rows: await enrichRows(rows, svc(), key), intel, exceptions };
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
      if (request.body.rollout?.enabled && !request.body.rollout.rings.length) return response.badRequest({ body: { message: 'a staged rollout needs at least one ring' } });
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
      if (request.body.rollout?.enabled && !request.body.rollout.rings.length) return response.badRequest({ body: { message: 'a staged rollout needs at least one ring' } });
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
      const run = await jobs.startJob(job, 'manual', await userOf(context, request));
      return response.ok({ body: run });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/jobs/{id}/rollout/{action}`, validate: { params: schema.object({ id: schema.string(), action: schema.oneOf([schema.literal('abort'), schema.literal('promote')]) }) } }, async (context, request, response) => {
    try { return response.ok({ body: await svc().jobs.rolloutAction(request.params.id, request.params.action, await userOf(context, request)) }); } catch (e) { return fail(response, e); }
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

  // ---- host context (asset criticality) -------------------------------

  router.put({
    path: `${P}/hosts/{id}/context`,
    validate: { params: schema.object({ id: schema.string() }), body: schema.object({ criticality_override: schema.nullable(schema.number({ min: 1, max: 5 })), internet_facing: schema.boolean(), owner: schema.string({ maxLength: 200, defaultValue: '' }) }) },
  }, async (context, request, response) => {
    try {
      const { engine } = svc();
      const h = await store().get<PatchHost>(INDEX.hosts, request.params.id);
      if (!h) return response.notFound({ body: { message: 'host not found' } });
      const next: PatchHost = { ...h, criticality_override: request.body.criticality_override ?? undefined, internet_facing: request.body.internet_facing || undefined, owner: request.body.owner || undefined };
      await store().put(INDEX.hosts, next);
      engine.sync().catch(() => undefined);   // re-rank with the new context
      return response.ok({ body: next });
    } catch (e) { return fail(response, e); }
  });

  // ---- exceptions -----------------------------------------------------

  router.get({ path: `${P}/exceptions`, validate: { query: schema.object({ cve: schema.maybe(schema.string()), agent_id: schema.maybe(schema.string()) }) } }, async (context, request, response) => {
    try {
      const f: any[] = [];
      if (request.query.cve) f.push({ term: { cve: request.query.cve.toUpperCase() } });
      if (request.query.agent_id) f.push({ term: { agent_id: request.query.agent_id } });
      const list = await store().all<FindingException>(INDEX.exceptions, f.length ? { bool: { filter: f } } : { match_all: {} });
      return response.ok({ body: list.sort((a, b) => b.created_at.localeCompare(a.created_at)) });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/exceptions`, validate: { body: exceptionBody } }, async (context, request, response) => {
    try {
      const b = request.body;
      const { engine } = svc();
      const s = await engine.settings();
      let expires: string | undefined;
      if (b.expires_at) {
        const t = Date.parse(b.expires_at);
        if (!Number.isFinite(t) || t <= Date.now()) return response.badRequest({ body: { message: 'expires_at must be a future date' } });
        expires = new Date(t).toISOString();
      }
      if (b.type !== 'false_positive' && s.exception_max_days > 0) {
        const max = Date.now() + s.exception_max_days * 86400000;
        if (!expires) return response.badRequest({ body: { message: `risk acceptances and mitigations must expire (at most ${s.exception_max_days} days, see Settings)` } });
        if (Date.parse(expires) > max) return response.badRequest({ body: { message: `the longest allowed exception is ${s.exception_max_days} days` } });
      }
      let agentName: string | undefined;
      if (b.agent_id) agentName = (await store().get<PatchHost>(INDEX.hosts, b.agent_id))?.agent_name ?? b.agent_id;
      const user = await userOf(context, request);
      const ts = new Date().toISOString();
      const docs: FindingException[] = [...new Set(b.cves.map((c) => c.trim().toUpperCase()))].filter((c) => /^[A-Z0-9-]{4,40}$/.test(c)).map((cve) => ({
        id: newId(), cve, agent_id: b.agent_id || undefined, agent_name: agentName, package: b.package || undefined, type: b.type as ExceptionType, reason: b.reason, expires_at: expires, created_by: user, created_at: ts,
      }));
      await store().bulk(INDEX.exceptions, docs);
      await engine.forward(docs.slice(0, 20).map((d) => ({ socblitz_patch: { type: 'exception', cve: d.cve, agent_id: d.agent_id ?? '', agent_name: d.agent_name ?? 'all hosts', exception_type: d.type, created_by: user, expires_at: d.expires_at ?? 'never', message: `${d.type.replace('_', ' ')} recorded for ${d.cve} on ${d.agent_name ?? 'all hosts'} by ${user}: ${d.reason.slice(0, 200)}` } })));
      engine.sync().catch(() => undefined);
      return response.ok({ body: docs });
    } catch (e) { return fail(response, e); }
  });

  router.delete({ path: `${P}/exceptions/{id}`, validate: { params: schema.object({ id: schema.string() }) } }, async (context, request, response) => {
    try { await store().delete(INDEX.exceptions, request.params.id); svc().engine.sync().catch(() => undefined); return response.ok({ body: { ok: true } }); } catch (e) { return fail(response, e); }
  });

  // ---- reports --------------------------------------------------------

  router.get({ path: `${P}/reports`, validate: { query: schema.object({ days: schema.number({ defaultValue: 90, min: 7, max: 730 }) }) } }, async (context, request, response) => {
    try {
      const { engine } = svc();
      const st = store();
      const days = request.query.days;
      const since = `now-${days}d`;
      const rem = await st.all<Remediation>(INDEX.remediations, { range: { fixed_at: { gte: since } } }, ['severity', 'kev', 'days', 'within_sla']);
      const mttr = {} as Reports['mttr'];
      for (const sev of SEVERITIES) {
        const d = rem.filter((r) => r.severity === sev).map((r) => r.days).sort((a, b) => a - b);
        const within = rem.filter((r) => r.severity === sev && r.within_sla).length;
        mttr[sev] = { count: d.length, avg_days: d.length ? Math.round((10 * d.reduce((a, b) => a + b, 0)) / d.length) / 10 : 0, median_days: d.length ? d[Math.floor(d.length / 2)] : 0, within_sla_pct: d.length ? Math.round((100 * within) / d.length) : 0 };
      }
      const kevD = rem.filter((r) => r.kev).map((r) => r.days);
      // open CVE × host by age of the (sticky) first detection
      const agingFromCves = async () => {
        const buckets = [{ bucket: '0–7 days', max: 7 }, { bucket: '8–30 days', max: 30 }, { bucket: '31–90 days', max: 90 }, { bucket: '91–180 days', max: 180 }, { bucket: '> 180 days', max: Infinity }]
          .map((b) => ({ ...b, Critical: 0, High: 0, Medium: 0, Low: 0 }));
        const nowT = Date.now();
        for (const c of await st.all<CveSummary>(INDEX.cves, { bool: { must_not: { term: { status: 'excepted' } } } }, ['severity', 'hosts', 'host_detected', 'first_detected_at'])) {
          if (c.severity === 'Untriaged') continue;
          for (const h of c.hosts) {
            const age = (nowT - Date.parse(c.host_detected?.[h] ?? c.first_detected_at)) / 86400000;
            const b = buckets.find((x) => age <= x.max)!;
            (b as any)[c.severity]++;
          }
        }
        return buckets.map(({ max, ...rest }) => rest);
      };
      const history = (await st.search<PostureSnapshot>(INDEX.history, { query: { range: { ts: { gte: since } } }, sort: [{ ts: 'asc' }] }, days + 5));
      const exc = await engine.exceptions();
      const nowMs = Date.now();
      const by_type = { risk_accepted: 0, false_positive: 0, mitigated: 0 } as Reports['exceptions']['by_type'];
      for (const e of exc) if (exceptionActive(e, nowMs)) by_type[e.type]++;
      const slaAgg = await st.agg(INDEX.cves, { query: { bool: { must_not: { term: { status: 'excepted' } } } }, aggs: { o: { terms: { field: 'overdue', size: 2 } } } });
      const sla_open = { within: 0, overdue: 0 };
      for (const b of slaAgg.o?.buckets ?? []) { if (b.key === 1 || b.key_as_string === 'true') sla_open.overdue = b.doc_count; else sla_open.within = b.doc_count; }
      const body: Reports = {
        window_days: days, mttr, mttr_kev: { count: kevD.length, avg_days: kevD.length ? Math.round((10 * kevD.reduce((a, b) => a + b, 0)) / kevD.length) / 10 : 0 }, remediated: rem.length,
        aging: await agingFromCves(), history, sla_open,
        exceptions: { active: exc.filter((e) => exceptionActive(e, nowMs)).length, expiring_7d: exc.filter((e) => e.expires_at && exceptionActive(e, nowMs) && Date.parse(e.expires_at) < nowMs + 7 * 86400000).length, expired: exc.filter((e) => !exceptionActive(e, nowMs)).length, by_type },
        intel: engine.intel.status(),
      };
      return response.ok({ body });
    } catch (e) { return fail(response, e); }
  });

  /** CSV of the CVE register (what auditors and managers ask for). */
  router.get({ path: `${P}/export/cves.csv`, validate: false }, async (context, request, response) => {
    try {
      const cves = await store().all<CveSummary>(INDEX.cves, { match_all: {} });
      cves.sort((a, b) => (b.risk ?? 0) - (a.risk ?? 0) || b.hosts_count - a.hosts_count);
      const cols = ['cve', 'priority', 'risk', 'severity', 'cvss', 'kev', 'kev_due', 'ransomware', 'epss', 'epss_percentile', 'status', 'hosts', 'fixable_hosts', 'reboot_fix_hosts', 'excepted_hosts', 'packages', 'first_detected', 'sla_due', 'overdue', 'host_names', 'risk_factors'];
      const lines = [cols.join(',')];
      for (const c of cves) {
        lines.push([c.id, c.priority, c.risk, c.severity, c.score, c.kev ? 'yes' : '', c.kev_due?.slice(0, 10), c.kev_ransomware ? 'yes' : '', c.epss, c.epss_pct, c.status, c.hosts_count, c.fixable_hosts, c.reboot_fix_hosts, c.excepted_hosts,
          c.packages.join(' '), c.first_detected_at?.slice(0, 10), c.sla_due_at?.slice(0, 10), c.overdue ? 'yes' : '', c.host_names.join(' '), (c.risk_factors ?? []).join('; ')].map(csvCell).join(','));
      }
      return response.ok({ body: lines.join('\n'), headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': `attachment; filename="vulnerabilities-${new Date().toISOString().slice(0, 10)}.csv"` } });
    } catch (e) { return fail(response, e); }
  });

  router.post({ path: `${P}/intel/refresh`, validate: false }, async (context, request, response) => {
    try {
      const { engine } = svc();
      const ids = (await store().all<CveSummary>(INDEX.cves, { match_all: {} }, ['id'])).map((c) => c.id);
      const s = await engine.settings();
      await engine.intel.refresh(new Set(ids), s.intel_enabled, true);
      engine.sync().catch(() => undefined);
      return response.ok({ body: engine.intel.status() });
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
