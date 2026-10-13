/*
 * Builds the SOC overview from the alerts index in a handful of aggregation
 * queries. Alert and case reads run as the CALLING user (their index
 * permissions apply, a read-only analyst sees what they may see); only the
 * cluster health probe and the manager API lookups use the server's own
 * credentials, and those return aggregate status, never alert content.
 */
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import {
  HealthItem, MitreColumn, Overview, Range, Severity, Source, Stream, StreamItem, TACTICS, TimeBucket,
} from '../../common';
import type { ManagerApi } from './manager';

export interface OverviewConfig {
  pattern: string;
  casesIndex: string;
  hq: { lat: number; lon: number; label: string };
}

const RANGE: Record<Range, { gte: string; interval: string; ms: number }> = {
  '1h': { gte: 'now-1h', interval: '1m', ms: 3600e3 },
  '6h': { gte: 'now-6h', interval: '5m', ms: 6 * 3600e3 },
  '24h': { gte: 'now-24h', interval: '30m', ms: 24 * 3600e3 },
  '7d': { gte: 'now-7d', interval: '6h', ms: 7 * 24 * 3600e3 },
};

const LEVEL_RANGES = [
  { key: 'low', to: 4 },
  { key: 'medium', from: 4, to: 8 },
  { key: 'high', from: 8, to: 12 },
  { key: 'critical', from: 12 },
];

const PRIVATE_V4 = [
  [10, 0, 8], [172, 16, 12], [192, 168, 16], [127, 0, 8], [169, 254, 16], [100, 64, 10], [0, 0, 8],
] as const;

export const isInternalIp = (ip: string): boolean => {
  const v4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const n = ((+v4[1] << 24) >>> 0) + (+v4[2] << 16) + (+v4[3] << 8) + +v4[4];
    return PRIVATE_V4.some(([a, b, bits]) => {
      const base = ((a << 24) >>> 0) + (b << 16);
      const mask = (0xffffffff << (32 - bits)) >>> 0;
      return ((n & mask) >>> 0) === ((base & mask) >>> 0);
    });
  }
  const l = ip.toLowerCase();
  return l === '::1' || l.startsWith('fe80:') || /^f[cd][0-9a-f]{2}:/.test(l);
};

const bucketCounts = (b: any): Record<Severity, number> => {
  const out = { low: 0, medium: 0, high: 0, critical: 0 } as Record<Severity, number>;
  for (const r of b?.sev?.buckets ?? []) out[r.key as Severity] = r.doc_count;
  return out;
};

const first = (v: any) => (Array.isArray(v) ? v[0] : v);

export class OverviewService {
  private mitreDb?: { at: number; map: Map<string, { name: string; tactics: string[] }> };
  private agentCache?: { at: number; value: { active: number; total: number; disconnected: number } | null; error?: string };

  constructor(private readonly cfg: OverviewConfig, private readonly manager: ManagerApi, private readonly logger: Logger) {}

  async overview(user: OpenSearchClient, internal: OpenSearchClient, range: Range): Promise<Overview> {
    const r = RANGE[range];
    const inRange = { range: { timestamp: { gte: r.gte } } };
    const [main, rate, stored, cases, cluster, agents, mitreDb] = await Promise.all([
      user.search({
        index: this.cfg.pattern,
        body: {
          size: 0,
          track_total_hits: true,
          query: inRange,
          aggs: {
            sev: { range: { field: 'rule.level', ranges: LEVEL_RANGES } },
            sources_n: { cardinality: { field: 'data.srcip' } },
            agents_n: { cardinality: { field: 'agent.id' } },
            timeline: {
              date_histogram: { field: 'timestamp', fixed_interval: r.interval, min_doc_count: 0, extended_bounds: { min: r.gte, max: 'now' } },
              aggs: { sev: { range: { field: 'rule.level', ranges: LEVEL_RANGES } } },
            },
            sources: {
              terms: { field: 'data.srcip', size: 500 },
              aggs: {
                lvl: { max: { field: 'rule.level' } },
                geo: {
                  filter: { exists: { field: 'GeoLocation.location' } },
                  aggs: { hit: { top_hits: { size: 1, _source: ['GeoLocation.location', 'GeoLocation.city_name', 'GeoLocation.country_name'] } } },
                },
              },
            },
            mitre: {
              terms: { field: 'rule.mitre.id', size: 500 },
              aggs: {
                lvl: { max: { field: 'rule.level' } },
                name: { terms: { field: 'rule.mitre.technique', size: 1 } },
                tactic: { terms: { field: 'rule.mitre.tactic', size: 14 } },
              },
            },
            mitre_alerts: { filter: { exists: { field: 'rule.mitre.id' } } },
          },
        },
      }),
      user.search({
        index: this.cfg.pattern,
        body: {
          size: 0,
          query: { range: { timestamp: { gte: 'now-30m/m' } } },
          aggs: {
            m: { date_histogram: { field: 'timestamp', fixed_interval: '1m', min_doc_count: 0, extended_bounds: { min: 'now-30m/m', max: 'now/m' } } },
            newest: { max: { field: 'timestamp' } },
          },
        },
      }),
      user.count({ index: this.cfg.pattern }).then((x) => Number((x.body as any).count) || 0).catch(() => 0),
      this.openCases(user),
      internal.cluster.health().then((x) => (x.body as any)).catch((e: any) => ({ status: 'unreachable', error: e?.message })),
      this.agentSummary(),
      this.mitre(),
    ]);
    const a = (main.body as any).aggregations ?? {};
    const rb = (rate.body as any).aggregations ?? {};

    // Per-minute counts; the last bucket is the minute in progress.
    const minutes: number[] = (rb.m?.buckets ?? []).map((b: any) => b.doc_count);
    const perMinute = minutes.slice(-31, -1);
    const rateNow = minutes.length > 1 ? minutes[minutes.length - 2] : minutes[0] ?? 0;

    const buckets: TimeBucket[] = (a.timeline?.buckets ?? []).map((b: any) => ({ t: b.key, total: b.doc_count, ...bucketCounts(b) }));

    // Sources: geolocated, internal (RFC 1918 etc.), or unknown (public, no geo).
    const sources: Source[] = [];
    const geo = { located: 0, unknown: 0, internal: 0 };
    for (const b of a.sources?.buckets ?? []) {
      const ip = String(b.key);
      const hit = b.geo?.hit?.hits?.hits?.[0]?._source?.GeoLocation;
      const loc = hit?.location;
      const s: Source = { ip, count: b.doc_count, max_level: Number(b.lvl?.value) || 0, internal: isInternalIp(ip) };
      if (!s.internal && loc && typeof loc.lat === 'number') {
        s.lat = loc.lat; s.lon = loc.lon; s.city = hit.city_name; s.country = hit.country_name;
      }
      geo[s.internal ? 'internal' : s.lat !== undefined ? 'located' : 'unknown']++;
      sources.push(s);
    }

    // MITRE matrix: a technique sits under every tactic ATT&CK lists for it
    // (manager's MITRE DB); without the DB fall back to the tactics the
    // alerts themselves carried.
    const columns: MitreColumn[] = TACTICS.map((t) => ({ ...t, count: 0, techniques: [] }));
    const byName = new Map(columns.map((c) => [c.name, c]));
    let techniques = 0;
    for (const b of a.mitre?.buckets ?? []) {
      const id = String(b.key);
      const db = mitreDb?.get(id);
      const tactics = db?.tactics.length ? db.tactics : (b.tactic?.buckets ?? []).map((x: any) => String(x.key));
      const cell = { id, name: db?.name ?? String(b.name?.buckets?.[0]?.key ?? id), count: b.doc_count, max_level: Number(b.lvl?.value) || 0 };
      let placed = false;
      for (const t of tactics) {
        const col = byName.get(t);
        if (col) { col.techniques.push(cell); col.count += cell.count; placed = true; }
      }
      if (placed) techniques++;
    }
    for (const c of columns) c.techniques.sort((x, y) => y.count - x.count || x.id.localeCompare(y.id));

    const newest = rb.newest?.value ? Number(rb.newest.value) : await this.newestAlert(user);
    const health = this.health(cluster, newest, agents);

    return {
      generated_at: new Date().toISOString(),
      range,
      pattern: this.cfg.pattern,
      hq: this.cfg.hq,
      kpis: {
        per_minute: perMinute,
        rate: rateNow,
        total: Number((main.body as any).hits?.total?.value) || 0,
        by_severity: bucketCounts(a),
        sources: Number(a.sources_n?.value) || 0,
        agents_hit: Number(a.agents_n?.value) || 0,
        open_cases: cases,
        stored,
        agents: agents.value,
      },
      health,
      timeline: { interval: r.interval, buckets },
      sources: sources.slice(0, 300),
      geo,
      mitre: { tactics: columns, techniques, tactics_hit: columns.filter((c) => c.count > 0).length, alerts: Number(a.mitre_alerts?.doc_count) || 0 },
    };
  }

  async stream(user: OpenSearchClient, minLevel: number, size: number): Promise<Stream> {
    const [res, rate] = await Promise.all([
      user.search({
        index: this.cfg.pattern,
        body: {
          size,
          sort: [{ timestamp: 'desc' }],
          query: { bool: { filter: [{ range: { timestamp: { gte: 'now-7d' } } }, { range: { 'rule.level': { gte: minLevel } } }] } },
          _source: ['timestamp', 'rule.level', 'rule.id', 'rule.description', 'rule.groups', 'rule.mitre.id', 'data.srcip', 'data.dstuser',
            'data.srcuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.ipAddress', 'agent.name', 'agent.id'],
        },
      }),
      user.count({ index: this.cfg.pattern, body: { query: { range: { timestamp: { gte: 'now-1m' } } } } })
        .then((x) => Number((x.body as any).count) || 0).catch(() => 0),
    ]);
    const items: StreamItem[] = ((res.body as any).hits?.hits ?? []).map((h: any) => {
      const s = h._source ?? {};
      const d = s.data ?? {};
      const win = d.win?.eventdata ?? {};
      return {
        id: h._id,
        index: h._index,
        timestamp: s.timestamp,
        level: Number(s.rule?.level) || 0,
        rule_id: String(s.rule?.id ?? ''),
        description: String(s.rule?.description ?? ''),
        groups: s.rule?.groups ?? [],
        srcip: first(d.srcip) ?? first(win.ipAddress) ?? undefined,
        target: first(d.dstuser) ?? first(win.targetUserName) ?? first(d.srcuser) ?? undefined,
        agent: s.agent?.name,
        mitre: s.rule?.mitre?.id ?? [],
      };
    });
    return { items, rate };
  }

  async alert(user: OpenSearchClient, index: string, id: string): Promise<any> {
    const re = new RegExp('^' + this.cfg.pattern.split(',').map((p) => p.trim().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')).join('|') + '$');
    if (!re.test(index)) throw Object.assign(new Error(`${index} is not an alerts index`), { statusCode: 400 });
    const { body } = await user.get({ index, id });
    return (body as any)._source;
  }

  private async newestAlert(user: OpenSearchClient): Promise<number | undefined> {
    try {
      const { body } = await user.search({ index: this.cfg.pattern, body: { size: 0, query: { range: { timestamp: { gte: 'now-7d' } } }, aggs: { n: { max: { field: 'timestamp' } } } } });
      const v = (body as any).aggregations?.n?.value;
      return v ? Number(v) : undefined;
    } catch { return undefined; }
  }

  private async openCases(user: OpenSearchClient): Promise<number | null> {
    try {
      const { body } = await user.count({
        index: this.cfg.casesIndex,
        body: { query: { bool: { must_not: [{ terms: { status: ['closed', 'resolved'] } }] } } },
      });
      return Number((body as any).count) || 0;
    } catch {
      return null;
    }
  }

  private async agentSummary() {
    if (this.agentCache && Date.now() - this.agentCache.at < 30e3) return this.agentCache;
    try {
      this.agentCache = { at: Date.now(), value: await this.manager.agentSummary() };
    } catch (e: any) {
      this.agentCache = { at: Date.now(), value: null, error: e?.message ?? String(e) };
    }
    return this.agentCache;
  }

  private async mitre() {
    // The ATT&CK DB only changes with a manager upgrade; retry hourly on failure.
    const ttl = this.mitreDb?.map.size ? 24 * 3600e3 : 3600e3;
    if (this.mitreDb && Date.now() - this.mitreDb.at < ttl) return this.mitreDb.map;
    try {
      this.mitreDb = { at: Date.now(), map: await this.manager.mitreTechniques() };
    } catch (e: any) {
      this.logger.warn(`socblitzSoc: MITRE DB unavailable, using alert tactics: ${e?.message ?? e}`);
      this.mitreDb = { at: Date.now(), map: new Map() };
    }
    return this.mitreDb.map;
  }

  private health(cluster: any, newest: number | undefined, agents: { value: any; error?: string }): HealthItem[] {
    const out: HealthItem[] = [];
    const cs = String(cluster?.status ?? 'unreachable');
    out.push({
      id: 'indexer', label: 'Indexer',
      status: cs === 'green' ? 'ok' : cs === 'yellow' ? 'warn' : 'down',
      detail: cluster?.error ? `Unreachable: ${cluster.error}` : `Cluster ${cs}, ${cluster?.number_of_nodes ?? '?'} node(s), ${cluster?.unassigned_shards ?? 0} unassigned shard(s)`,
    });
    const age = newest ? (Date.now() - newest) / 60e3 : Infinity;
    out.push({
      id: 'ingest', label: 'Ingest',
      status: age <= 5 ? 'ok' : age <= 30 ? 'warn' : 'down',
      detail: newest ? `Newest alert ${age < 1 ? 'under a minute' : `${Math.round(age)} min`} ago` : 'No alerts in the last 7 days',
    });
    out.push({
      id: 'manager', label: 'Manager',
      status: agents.value ? 'ok' : 'down',
      detail: agents.value ? 'Wazuh API reachable' : `Wazuh API: ${agents.error ?? 'unreachable'}`,
    });
    if (agents.value) {
      const { active, total, disconnected } = agents.value;
      out.push({
        id: 'agents', label: 'Agents',
        status: total === 0 || active === 0 ? 'down' : active < total ? 'warn' : 'ok',
        detail: `${active}/${total} active${disconnected ? `, ${disconnected} disconnected` : ''}`,
      });
    }
    return out;
  }

}
