import { schema } from '@osd/config-schema';
import type { IRouter, Logger, OpenSearchDashboardsRequest } from '../../../../src/core/server';
import {
  API_BASE, Anomaly, ANOMALY_KINDS, BANDS, Band, DEFAULT_SETTINGS, EntityDetail, EntityScore, ENTITY_TYPES, EntityType, Overview,
  ScoreSnapshot, UebaSettings, WatchlistEntry,
} from '../../common';
import type { Engine } from '../services/engine';
import { INDEX, newId, Store } from '../services/store';
import { entityQuery, entityId } from '../services/entities';

interface Deps { router: IRouter; logger: Logger; engine: Engine; writeRoles: string[] }

/** Caller's name for audit fields: the security plugin knows it, the request object doesn't. */
const userOf = async (context: any, request: OpenSearchDashboardsRequest): Promise<string> => {
  try {
    const { body } = await context.core.opensearch.client.asCurrentUser.transport.request({ method: 'GET', path: '/_plugins/_security/authinfo' });
    if ((body as any)?.user_name) return String((body as any).user_name);
  } catch { /* no security plugin */ }
  const h = request.headers as Record<string, any>;
  const sec = (request as any).auth?.credentials ?? {};
  return String(h['x-proxy-user'] ?? sec.username ?? sec.user?.username ?? 'dashboard-user');
};

const typeSchema = schema.oneOf(ENTITY_TYPES.map((t) => schema.literal(t)) as any);
const bandSchema = schema.oneOf(BANDS.map((b) => schema.literal(b)) as any);
const sevSchema = schema.oneOf([schema.literal('high'), schema.literal('medium'), schema.literal('low')]);

export function defineRoutes({ router, logger, engine, writeRoles }: Deps) {
  // `engine` is a stand-in until the plugin's start phase; resolve its store per call.
  const store = new Proxy({}, { get: (_t, p) => { const v = (engine.store as any)[p]; return typeof v === 'function' ? v.bind(engine.store) : v; } }) as Store;
  const P = API_BASE;
  const fail = (response: any, e: any) => {
    const status = e?.statusCode ?? e?.meta?.statusCode ?? 500;
    if (status >= 500) logger.error(`socblitzUeba: ${e?.message ?? e}`);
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

  router.get({ path: `${P}/status`, validate: false }, async (context, request, response) => {
    try { return response.ok({ body: { ...engine.status(), can_write: await canWrite(context) } }); } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/overview`, validate: false }, async (context, request, response) => {
    try {
      const s = await engine.settings();
      const latest = await store.search<EntityScore>(INDEX.latest, { query: { match_all: {} }, sort: [{ score: 'desc' }] }, 10000);
      const entities = { user: 0, host: 0, ip: 0 } as Record<EntityType, number>;
      const bands = { critical: 0, high: 0, medium: 0, low: 0, info: 0 } as Record<Band, number>;
      const top = { user: [] as EntityScore[], host: [] as EntityScore[], ip: [] as EntityScore[] };
      for (const e of latest) { entities[e.type]++; bands[e.band]++; if (top[e.type].length < 10) top[e.type].push(e); }
      const recent = await store.search<Anomaly>(INDEX.anomalies, { query: { bool: { filter: [{ range: { timestamp: { gte: 'now-24h' } } }] } }, sort: [{ timestamp: 'desc' }] }, 500);
      const byKind: Record<string, number> = {};
      for (const a of recent) byKind[a.kind] = (byKind[a.kind] ?? 0) + 1;
      const trendAgg = await store.agg(INDEX.snapshots, {
        query: { range: { computed_at: { gte: `now-${s.window_days}d` } } },
        aggs: { t: { date_histogram: { field: 'computed_at', fixed_interval: s.window_days > 3 ? '6h' : '1h', min_doc_count: 1 }, aggs: { b: { terms: { field: 'band', size: 5 } } } } },
      });
      const trend = (trendAgg.t?.buckets ?? []).map((b: any) => {
        const row: any = { ts: b.key_as_string, critical: 0, high: 0, medium: 0, low: 0 };
        for (const bb of b.b?.buckets ?? []) if (bb.key in row) row[bb.key] = bb.doc_count;
        return row;
      });
      const body: Overview = {
        status: { ...engine.status(), can_write: await canWrite(context) }, entities, bands, anomalies_24h: recent.length, anomalies_by_kind: byKind, top,
        recent_anomalies: recent.filter((a) => a.status === 'open').slice(0, 15), watchlist_hits: latest.filter((e) => e.watchlisted).slice(0, 10), trend,
      };
      return response.ok({ body });
    } catch (e) { return fail(response, e); }
  });

  router.get(
    { path: `${P}/entities`, validate: { query: schema.object({ type: schema.maybe(typeSchema), band: schema.maybe(bandSchema), search: schema.string({ defaultValue: '' }), watchlisted: schema.maybe(schema.boolean()), limit: schema.number({ defaultValue: 200, min: 1, max: 2000 }) }) } },
    async (context, request, response) => {
      try {
        const q = request.query as any;
        const filter: any[] = [];
        if (q.type) filter.push({ term: { type: q.type } });
        if (q.band) filter.push({ term: { band: q.band } });
        if (q.watchlisted) filter.push({ term: { watchlisted: true } });
        if (q.search) filter.push({ bool: { should: [{ wildcard: { name: { value: `*${String(q.search).toLowerCase()}*` } } }, { wildcard: { related: { value: `*${String(q.search).toLowerCase()}*` } } }], minimum_should_match: 1 } });
        const items = await store.search<EntityScore>(INDEX.latest, { query: filter.length ? { bool: { filter } } : { match_all: {} }, sort: [{ score: 'desc' }, { alerts: 'desc' }] }, q.limit);
        return response.ok({ body: items });
      } catch (e) { return fail(response, e); }
    }
  );

  router.get(
    { path: `${P}/entities/{type}/{name}`, validate: { params: schema.object({ type: typeSchema, name: schema.string({ minLength: 1 }) }) } },
    async (context, request, response) => {
      try {
        const { type, name } = request.params as { type: EntityType; name: string };
        const s = await engine.settings();
        const id = entityId(type, name);
        let entity = await store.get<EntityScore>(INDEX.latest, id);
        if (!entity) {
          entity = {
            id, type, name, aliases: [name], score: 0, band: 'info', raw: 0, bonus: [], alerts: 0, alerts_24h: 0, max_level: 0, tactics: [], by_level: {}, top_rules: [],
            related: [], countries: [], auth_failed: 0, auth_success: 0, anomalies_open: 0, first_seen: '', last_seen: '', computed_at: '',
          };
        }
        const trend = await store.search<ScoreSnapshot>(INDEX.snapshots, { query: { term: { entity_id: id } }, sort: [{ computed_at: 'asc' }] }, 1000);
        const anomalies = await store.search<Anomaly>(INDEX.anomalies, { query: { bool: { filter: [{ term: { entity_type: type } }, { term: { entity: name } }] } }, sort: [{ timestamp: 'desc' }] }, 200);
        const watch = (await store.search<WatchlistEntry>(INDEX.watchlist, { query: { bool: { filter: [{ term: { entity_type: type } }, { term: { entity: name } }] } } }, 1))[0];
        // alerts with the caller's own session, so index permissions apply
        const os = context.core.opensearch.client.asCurrentUser;
        const q = { bool: { filter: [{ range: { timestamp: { gte: `now-${s.window_days}d` } } }, entityQuery(type, entity.aliases)] } };
        const r: any = await os.search({
          index: engine.pattern, size: 150, ignore_unavailable: true,
          body: {
            query: q, sort: [{ 'rule.level': 'desc' }, { timestamp: 'desc' }],
            _source: ['timestamp', 'rule.id', 'rule.description', 'rule.level', 'rule.groups', 'rule.mitre.tactic', 'agent.name', 'data.srcip', 'data.dstuser', 'data.srcuser', 'data.win.eventdata.targetUserName', 'data.geo.country_iso_code'],
            aggs: {
              hours: { terms: { size: 24, script: { source: "doc['timestamp'].value.withZoneSameInstant(ZoneId.of(params.tz)).getHour()", params: { tz: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' } } } },
              days: { date_histogram: { field: 'timestamp', fixed_interval: '1d', min_doc_count: 0 }, aggs: { lvl: { max: { field: 'rule.level' } } } },
            },
          },
        } as any).catch(async (e: any) => {
          if (!/script/i.test(e?.message ?? '')) throw e;
          return os.search({ index: engine.pattern, size: 150, ignore_unavailable: true, body: { query: q, sort: [{ 'rule.level': 'desc' }, { timestamp: 'desc' }], aggs: { days: { date_histogram: { field: 'timestamp', fixed_interval: '1d', min_doc_count: 0 }, aggs: { lvl: { max: { field: 'rule.level' } } } } } } } as any);
        });
        const hourly = new Array(24).fill(0);
        for (const b of r.body?.aggregations?.hours?.buckets ?? []) { const h = Number(b.key); if (h >= 0 && h < 24) hourly[h] = b.doc_count; }
        const daily = (r.body?.aggregations?.days?.buckets ?? []).map((b: any) => ({ ts: b.key_as_string, count: b.doc_count, max_level: b.lvl?.value ?? 0 }));
        const alerts = (r.body?.hits?.hits ?? []).map((h: any) => {
          const d = h._source;
          return {
            timestamp: d.timestamp, rule_id: d.rule?.id, description: d.rule?.description, level: d.rule?.level, agent: d.agent?.name, groups: d.rule?.groups ?? [],
            tactic: d.rule?.mitre?.tactic?.[0], srcip: d.data?.srcip, user: d.data?.dstuser ?? d.data?.win?.eventdata?.targetUserName ?? d.data?.srcuser, country: d.data?.geo?.country_iso_code,
          };
        });
        const body: EntityDetail = { entity, trend, anomalies, alerts, hourly, daily, watchlist: watch };
        return response.ok({ body });
      } catch (e) { return fail(response, e); }
    }
  );

  router.get(
    { path: `${P}/anomalies`, validate: { query: schema.object({ status: schema.maybe(schema.oneOf([schema.literal('open'), schema.literal('acknowledged')])), kind: schema.maybe(schema.oneOf(ANOMALY_KINDS.map((k) => schema.literal(k)) as any)), severity: schema.maybe(sevSchema), entity: schema.maybe(schema.string()), days: schema.number({ defaultValue: 7, min: 1, max: 90 }), limit: schema.number({ defaultValue: 500, min: 1, max: 5000 }) }) } },
    async (context, request, response) => {
      try {
        const q = request.query as any;
        const filter: any[] = [{ range: { timestamp: { gte: `now-${q.days}d` } } }];
        if (q.status) filter.push({ term: { status: q.status } });
        if (q.kind) filter.push({ term: { kind: q.kind } });
        if (q.severity) filter.push({ term: { severity: q.severity } });
        if (q.entity) filter.push({ wildcard: { entity: { value: `*${String(q.entity).toLowerCase()}*` } } });
        return response.ok({ body: await store.search<Anomaly>(INDEX.anomalies, { query: { bool: { filter } }, sort: [{ timestamp: 'desc' }] }, q.limit) });
      } catch (e) { return fail(response, e); }
    }
  );

  router.post(
    { path: `${P}/anomalies/{id}/ack`, validate: { params: schema.object({ id: schema.string({ minLength: 1 }) }), body: schema.object({ acknowledged: schema.boolean({ defaultValue: true }) }) } },
    async (context, request, response) => {
      try {
        const a = await store.get<Anomaly>(INDEX.anomalies, request.params.id);
        if (!a) return response.notFound({ body: { message: 'anomaly not found' } });
        const ack = (request.body as any).acknowledged;
        const doc: Anomaly = { ...a, status: ack ? 'acknowledged' : 'open', acknowledged_by: ack ? await userOf(context, request) : undefined, acknowledged_at: ack ? new Date().toISOString() : undefined };
        return response.ok({ body: await store.put(INDEX.anomalies, doc) });
      } catch (e) { return fail(response, e); }
    }
  );

  router.get({ path: `${P}/watchlist`, validate: false }, async (context, request, response) => {
    try { return response.ok({ body: await store.search<WatchlistEntry>(INDEX.watchlist, { query: { match_all: {} }, sort: [{ added_at: 'desc' }] }, 2000) }); } catch (e) { return fail(response, e); }
  });
  router.post(
    { path: `${P}/watchlist`, validate: { body: schema.object({ entity_type: typeSchema, entity: schema.string({ minLength: 1, maxLength: 256 }), note: schema.string({ defaultValue: '', maxLength: 1000 }) }) } },
    async (context, request, response) => {
      try {
        const b = request.body as any;
        const entity = b.entity_type === 'ip' ? b.entity.trim() : b.entity.trim().toLowerCase();
        const existing = (await store.search<WatchlistEntry>(INDEX.watchlist, { query: { bool: { filter: [{ term: { entity_type: b.entity_type } }, { term: { entity } }] } } }, 1))[0];
        const doc: WatchlistEntry = { id: existing?.id ?? newId(), entity_type: b.entity_type, entity, note: b.note, added_by: existing?.added_by ?? await userOf(context, request), added_at: existing?.added_at ?? new Date().toISOString() };
        await store.put(INDEX.watchlist, doc);
        const latest = await store.get<EntityScore>(INDEX.latest, entityId(b.entity_type, entity));
        if (latest) await store.put(INDEX.latest, { ...latest, watchlisted: true });
        return response.ok({ body: doc });
      } catch (e) { return fail(response, e); }
    }
  );
  router.delete({ path: `${P}/watchlist/{id}`, validate: { params: schema.object({ id: schema.string({ minLength: 1 }) }) } }, async (context, request, response) => {
    try {
      const w = await store.get<WatchlistEntry>(INDEX.watchlist, request.params.id);
      await store.delete(INDEX.watchlist, request.params.id);
      if (w) { const latest = await store.get<EntityScore>(INDEX.latest, entityId(w.entity_type, w.entity)); if (latest) await store.put(INDEX.latest, { ...latest, watchlisted: false }); }
      return response.ok({ body: { ok: true } });
    } catch (e) { return fail(response, e); }
  });

  router.get({ path: `${P}/settings`, validate: false }, async (context, request, response) => {
    try { return response.ok({ body: await engine.settings() }); } catch (e) { return fail(response, e); }
  });
  router.put(
    {
      path: `${P}/settings`,
      validate: {
        body: schema.object({
          window_days: schema.number({ min: 1, max: 30 }), baseline_days: schema.number({ min: 7, max: 90 }), half_life_days: schema.number({ min: 0.5, max: 30 }),
          k: schema.number({ min: 5, max: 1000 }), min_level: schema.number({ min: 1, max: 15 }),
          bands: schema.object({ critical: schema.number({ min: 1, max: 100 }), high: schema.number({ min: 1, max: 100 }), medium: schema.number({ min: 1, max: 100 }), low: schema.number({ min: 0, max: 100 }) }),
          alert_to_wazuh: schema.boolean(), alert_bands: schema.arrayOf(bandSchema), alert_anomaly_severity: schema.arrayOf(sevSchema),
          ignore_users: schema.arrayOf(schema.string(), { maxSize: 500 }), privileged_users_regex: schema.string({ maxLength: 500 }), refresh_minutes: schema.number({ min: 5, max: 1440 }),
        }),
      },
    },
    async (context, request, response) => {
      try {
        const b = request.body as any;
        if (!(b.bands.critical > b.bands.high && b.bands.high > b.bands.medium && b.bands.medium > b.bands.low)) return response.badRequest({ body: { message: 'band thresholds must be strictly decreasing: critical > high > medium > low' } });
        try { new RegExp(b.privileged_users_regex); } catch { return response.badRequest({ body: { message: 'privileged_users_regex is not a valid regular expression' } }); }
        const doc: UebaSettings = { ...DEFAULT_SETTINGS, ...b, id: 'settings', ignore_users: b.ignore_users.map((u: string) => u.trim().toLowerCase()).filter(Boolean), updated_at: new Date().toISOString(), updated_by: await userOf(context, request) };
        return response.ok({ body: await store.put(INDEX.settings, doc) });
      } catch (e) { return fail(response, e); }
    }
  );

  router.post({ path: `${P}/refresh`, validate: false }, async (context, request, response) => {
    try {
      logger.info(`socblitzUeba: manual refresh requested by ${await userOf(context, request)}`);
      // run in the background; the caller polls /status
      engine.refresh().catch(() => undefined);
      return response.ok({ body: engine.status() });
    } catch (e) { return fail(response, e); }
  });
}
