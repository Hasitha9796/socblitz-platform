/*
 * Risk scoring. For each entity type we aggregate the alerts of the scoring
 * window once per field the entity can appear in, merge the buckets by
 * normalised name, and turn the level-weighted, time-decayed alert mass into
 * a 0-100 score:
 *
 *   mass  = Σ_range Σ_level  w(level) · log2(1 + n) · decay(age)
 *           w(level) = level² / 10,  n = alerts of that level in the range,
 *           decay = 0.5 ^ (age / half_life)   (3 date ranges approximate it)
 *   score = 100 · (1 − e^(−(mass + bonus) / k))
 *
 * The log keeps volume from swamping severity: 1 000 level-3 alerts weigh
 * 9, one level-13 alert weighs 17, twenty of them 74.
 *
 * `bonus` is explicit, explainable context: attack diversity (distinct MITRE
 * tactics), GeoIP policy/travel/anonymiser hits from the geoip pack, a brute
 * force that ended in a success, open behaviour anomalies and being on the
 * watchlist. Everything that feeds the score is stored with it so the UI can
 * explain a number rather than just show it.
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';
import { Band, EntityScore, EntityType, RuleHit, UebaSettings, bandOf } from '../../common';
import { FIELDS, entityId, isNoiseUser, normalize, publicIpFilter } from './entities';

const RANGES = (now: number, window: number) => [
  { key: 'r0', from: now - 1 * 86400e3, to: now, age: 0.5 },
  { key: 'r1', from: now - 3 * 86400e3, to: now - 1 * 86400e3, age: 2 },
  { key: 'r2', from: now - window * 86400e3, to: now - 3 * 86400e3, age: (3 + window) / 2 },
];

const GEO_GROUPS = ['geoip_policy', 'geoip_travel', 'geoip_anonymizer', 'geoip_baseline', 'geoip_compromise', 'geoip_bruteforce'];

interface Merged {
  aliases: Set<string>;
  ranges: Record<string, Record<string, number>>; // rangeKey -> level -> count
  alerts: number;
  alerts_24h: number;
  max_level: number;
  tactics: Set<string>;
  rules: Map<string, RuleHit>;
  related: Map<string, number>;
  countries: Set<string>;
  geo: Record<string, number>;
  auth_failed: number;
  auth_success: number;
  first_seen: number;
  last_seen: number;
}

function aggsFor(type: EntityType, field: string, now: number, s: UebaSettings, max: number) {
  const relatedField = type === 'user' ? 'agent.name' : 'data.dstuser';
  return {
    e: {
      terms: { field, size: max, order: { _count: 'desc' } },
      aggs: {
        ranges: {
          date_range: { field: 'timestamp', ranges: RANGES(now, s.window_days).map((r) => ({ key: r.key, from: new Date(r.from).toISOString(), to: new Date(r.to).toISOString() })) },
          aggs: { levels: { terms: { field: 'rule.level', size: 20 } } },
        },
        max_level: { max: { field: 'rule.level' } },
        first_seen: { min: { field: 'timestamp' } },
        last_seen: { max: { field: 'timestamp' } },
        tactics: { terms: { field: 'rule.mitre.tactic', size: 15 } },
        rules: { terms: { field: 'rule.id', size: 8, order: { max_level: 'desc' } }, aggs: { max_level: { max: { field: 'rule.level' } }, desc: { terms: { field: 'rule.description', size: 1 } } } },
        related: { terms: { field: relatedField, size: 10 } },
        countries: { terms: { field: 'data.geo.country_iso_code', size: 10 } },
        geo: { filters: { filters: Object.fromEntries(GEO_GROUPS.map((g) => [g, { term: { 'rule.groups': g } }])) } },
        auth: { filters: { filters: { failed: { terms: { 'rule.groups': ['authentication_failed', 'authentication_failures', 'win_authentication_failed', 'invalid_login'] } }, success: { term: { 'rule.groups': 'authentication_success' } } } } },
      },
    },
  };
}

export class Scoring {
  constructor(private readonly client: OpenSearchClient, private readonly logger: Logger) {}

  async compute(pattern: string, type: EntityType, s: UebaSettings, now: number, maxEntities: number): Promise<Map<string, Merged>> {
    const merged = new Map<string, Merged>();
    const base: any[] = [
      { range: { timestamp: { gte: new Date(now - s.window_days * 86400e3).toISOString(), lte: new Date(now).toISOString() } } },
      { range: { 'rule.level': { gte: s.min_level } } },
    ];
    if (type === 'ip') base.push(publicIpFilter());
    for (const field of FIELDS[type]) {
      const body = { query: { bool: { filter: [...base, { exists: { field } }] } }, aggs: aggsFor(type, field, now, s, maxEntities) };
      let r: any;
      try {
        r = await this.client.search({ index: pattern, size: 0, body, ignore_unavailable: true } as any);
      } catch (e: any) {
        this.logger.warn(`socblitzUeba: aggregation on ${field} failed: ${e?.message ?? e}`);
        continue;
      }
      for (const b of r.body?.aggregations?.e?.buckets ?? []) {
        const name = normalize(type, b.key);
        if (!name || (type === 'user' && isNoiseUser(name, s.ignore_users))) continue;
        const m = merged.get(name) ?? {
          aliases: new Set(), ranges: {}, alerts: 0, alerts_24h: 0, max_level: 0, tactics: new Set(), rules: new Map(), related: new Map(),
          countries: new Set(), geo: {}, auth_failed: 0, auth_success: 0, first_seen: Infinity, last_seen: 0,
        };
        m.aliases.add(String(b.key));
        m.alerts += b.doc_count;
        m.max_level = Math.max(m.max_level, b.max_level?.value ?? 0);
        m.first_seen = Math.min(m.first_seen, b.first_seen?.value ?? Infinity);
        m.last_seen = Math.max(m.last_seen, b.last_seen?.value ?? 0);
        for (const rb of b.ranges?.buckets ?? []) {
          const lv = (m.ranges[rb.key] ??= {});
          for (const lb of rb.levels?.buckets ?? []) lv[lb.key] = (lv[lb.key] ?? 0) + lb.doc_count;
          if (rb.key === 'r0') m.alerts_24h += rb.doc_count;
        }
        for (const t of b.tactics?.buckets ?? []) m.tactics.add(t.key);
        for (const rb of b.rules?.buckets ?? []) {
          const cur = m.rules.get(rb.key);
          const hit: RuleHit = { id: String(rb.key), description: rb.desc?.buckets?.[0]?.key ?? '', level: rb.max_level?.value ?? 0, count: (cur?.count ?? 0) + rb.doc_count };
          m.rules.set(rb.key, hit);
        }
        for (const rb of b.related?.buckets ?? []) {
          const rn = type === 'user' ? normalize('host', rb.key) : normalize('user', rb.key);
          if (rn && !(type !== 'user' && isNoiseUser(rn, s.ignore_users))) m.related.set(rn, (m.related.get(rn) ?? 0) + rb.doc_count);
        }
        for (const cb of b.countries?.buckets ?? []) m.countries.add(cb.key);
        for (const [g, gb] of Object.entries<any>(b.geo?.buckets ?? {})) m.geo[g] = (m.geo[g] ?? 0) + gb.doc_count;
        m.auth_failed += b.auth?.buckets?.failed?.doc_count ?? 0;
        m.auth_success += b.auth?.buckets?.success?.doc_count ?? 0;
        merged.set(name, m);
      }
    }
    return merged;
  }

  /** Turn merged buckets into scored entities. `anomaliesOpen`/`watchlist` are looked up by entity id. */
  score(type: EntityType, merged: Map<string, Merged>, s: UebaSettings, now: number, anomaliesOpen: Map<string, number>, watchlist: Set<string>, previous: Map<string, Band>): EntityScore[] {
    const out: EntityScore[] = [];
    const ranges = RANGES(now, s.window_days);
    for (const [name, m] of merged) {
      let raw = 0;
      const by_level: Record<string, number> = {};
      for (const r of ranges) {
        const decay = Math.pow(0.5, r.age / s.half_life_days);
        for (const [level, count] of Object.entries(m.ranges[r.key] ?? {})) {
          const lv = Number(level);
          by_level[level] = (by_level[level] ?? 0) + count;
          raw += Math.log2(1 + count) * (lv * lv) / 10 * decay;
        }
      }
      const bonus: EntityScore['bonus'] = [];
      const tactics = [...m.tactics];
      if (tactics.length >= 2) bonus.push({ reason: `${tactics.length} MITRE tactics`, points: Math.min(tactics.length, 6) * 4 });
      if (m.geo.geoip_compromise) bonus.push({ reason: 'brute force that succeeded (GeoIP)', points: 40 });
      if (m.geo.geoip_travel) bonus.push({ reason: 'impossible travel', points: 25 });
      if (m.geo.geoip_policy) bonus.push({ reason: 'blocked / non-allowed country', points: 15 });
      if (m.geo.geoip_anonymizer) bonus.push({ reason: 'VPN / hosting network', points: 8 });
      if (m.geo.geoip_baseline) bonus.push({ reason: 'new country / network for the account', points: 8 });
      if (m.auth_failed >= 20 && m.auth_success >= 1 && type !== 'host') bonus.push({ reason: `${m.auth_failed} failed logins then success`, points: 20 });
      const id = entityId(type, name);
      const open = anomaliesOpen.get(id) ?? 0;
      if (open) bonus.push({ reason: `${open} open anomal${open === 1 ? 'y' : 'ies'}`, points: Math.min(open, 3) * 8 });
      if (watchlist.has(id)) bonus.push({ reason: 'on the watchlist', points: 10 });
      const mass = raw + bonus.reduce((a, b) => a + b.points, 0);
      const score = Math.round(100 * (1 - Math.exp(-mass / s.k)));
      out.push({
        id, type, name, aliases: [...m.aliases], score, band: bandOf(score, s.bands), raw: Math.round(raw * 10) / 10, bonus,
        alerts: m.alerts, alerts_24h: m.alerts_24h, max_level: m.max_level, tactics, by_level,
        top_rules: [...m.rules.values()].sort((a, b) => b.level - a.level || b.count - a.count).slice(0, 8),
        related: [...m.related.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k]) => k),
        countries: [...m.countries], auth_failed: m.auth_failed, auth_success: m.auth_success, anomalies_open: open,
        first_seen: new Date(m.first_seen === Infinity ? now : m.first_seen).toISOString(), last_seen: new Date(m.last_seen || now).toISOString(),
        computed_at: new Date(now).toISOString(), previous_band: previous.get(id), watchlisted: watchlist.has(id),
      });
    }
    return out.sort((a, b) => b.score - a.score);
  }
}
