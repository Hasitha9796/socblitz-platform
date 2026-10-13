/*
 * Behaviour anomalies: the last 24 h of an entity compared with its own
 * baseline (the `baseline_days` before that). Detected once per refresh and
 * stored with a deterministic id (entity + kind + day + evidence), so a
 * re-run never duplicates and an analyst's acknowledgement sticks.
 *
 *   geo-derived     the GeoIP pack already decided (rules 100611-100620):
 *                   impossible travel, privileged login abroad, blocked
 *                   country, new country / network for the account, VPN
 *   new_host_for_user / new_user_on_host   successful logins, user↔host pairs
 *   unusual_hour    logins in hours the account never (<2 %) used before —
 *                   one anomaly per account and day, baseline ≥ 30 logins
 *                   over ≥ 5 days
 *   volume_spike    alerts in 24 h > mean + 3σ of the baseline's daily counts
 *   new_rule_for_entity   a level ≥ 7 rule never seen for the entity before
 */
import { createHash } from 'crypto';
import type { OpenSearchClient, Logger } from '../../../../src/core/server';
import { Anomaly, AnomalyKind, ANOMALY_LABEL, EntityType, Severity, UebaSettings } from '../../common';
import { FIELDS, USER_FIELDS, isNoiseUser, normalize } from './entities';

const GEO_RULES: Record<string, { kind: AnomalyKind; severity: Severity }> = {
  '100620': { kind: 'impossible_travel', severity: 'high' },
  '100612': { kind: 'privileged_abroad', severity: 'high' },
  '100611': { kind: 'blocked_country', severity: 'high' },
  '100617': { kind: 'new_country_org', severity: 'medium' },
  '100615': { kind: 'new_country', severity: 'medium' },
  '100614': { kind: 'anonymizer', severity: 'medium' },
  '100613': { kind: 'anonymizer', severity: 'medium' },
  '100616': { kind: 'new_asn', severity: 'low' },
};

const day = (ts: number) => new Date(ts).toISOString().slice(0, 10);
const aid = (...parts: Array<string | number>) => createHash('sha1').update(parts.join('|')).digest('hex').slice(0, 24);

export class AnomalyDetector {
  private scriptsOk = true;
  constructor(private readonly client: OpenSearchClient, private readonly logger: Logger) {}

  private async search(pattern: string, body: any): Promise<any> {
    const r = await this.client.search({ index: pattern, size: body.size ?? 0, body, ignore_unavailable: true } as any);
    return r.body;
  }

  async detect(pattern: string, s: UebaSettings, now: number): Promise<Anomaly[]> {
    const out: Anomaly[] = [];
    const recentFrom = new Date(now - 86400e3).toISOString();
    const baseFrom = new Date(now - s.baseline_days * 86400e3).toISOString();
    const nowIso = new Date(now).toISOString();
    const mk = (entity_type: EntityType, entity: string, kind: AnomalyKind, severity: Severity, ts: number, evidence: Record<string, any>, summary: string, key = ''): Anomaly => ({
      id: aid(entity_type, entity, kind, day(ts), key), entity_type, entity, kind, severity, timestamp: new Date(ts).toISOString(),
      summary, evidence, status: 'open',
    });

    // 1. GeoIP pack verdicts of the last 24 h
    try {
      const r = await this.search(pattern, {
        size: 500, sort: [{ timestamp: 'desc' }], _source: ['timestamp', 'rule.id', 'rule.description', 'data.dstuser', 'data.srcip', 'data.geo', 'data.as', 'data.source', 'agent.name'],
        query: { bool: { filter: [{ range: { timestamp: { gte: recentFrom } } }, { terms: { 'rule.id': Object.keys(GEO_RULES) } }] } },
      });
      for (const h of r.hits?.hits ?? []) {
        const d = h._source; const g = GEO_RULES[d.rule.id]; const user = normalize('user', d.data?.dstuser ?? '');
        if (!g || !user || isNoiseUser(user, s.ignore_users)) continue;
        const geo = d.data?.geo ?? {}; const ip = d.data?.srcip ?? '';
        out.push(mk('user', user, g.kind, g.severity, Date.parse(d.timestamp), {
          srcip: ip, country: geo.country_iso_code, country_name: geo.country_name, city: geo.city_name, asn: d.data?.as?.number,
          as_org: d.data?.as?.organization?.name, travel: geo.travel, channel: d.data?.source?.channel, rule_id: d.rule.id, agent: d.agent?.name,
        }, d.rule.description, `${ip}:${geo.country_iso_code ?? ''}`));
      }
    } catch (e: any) { this.logger.warn(`socblitzUeba: geo anomalies failed: ${e?.message ?? e}`); }

    // 2. Successful logins: user↔host pairs and hour-of-day, recent vs baseline
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
    const loginAggs = (field: string) => ({
      u: {
        terms: { field, size: 400 },
        aggs: {
          hosts: { terms: { field: 'agent.name', size: 50 } },
          days: { date_histogram: { field: 'timestamp', fixed_interval: '1d', min_doc_count: 1 } },
          ...(this.scriptsOk ? { hours: { terms: { size: 24, script: { source: "doc['timestamp'].value.withZoneSameInstant(ZoneId.of(params.tz)).getHour()", params: { tz } } } } } : {}),
        },
      },
    });
    type UStat = { hosts: Map<string, number>; hours: number[]; total: number; days: Set<string>; recentTs: number };
    const collect = async (from: string, to: string): Promise<Map<string, UStat>> => {
      const m = new Map<string, UStat>();
      for (const field of USER_FIELDS) {
        let r: any;
        try {
          r = await this.search(pattern, { query: { bool: { filter: [{ range: { timestamp: { gte: from, lt: to } } }, { term: { 'rule.groups': 'authentication_success' } }, { exists: { field } }] } }, aggs: loginAggs(field) });
        } catch (e: any) {
          if (/script/i.test(e?.message ?? '') && this.scriptsOk) { this.scriptsOk = false; this.logger.warn('socblitzUeba: painless scripts unavailable; unusual_hour disabled'); return collect(from, to); }
          this.logger.warn(`socblitzUeba: login aggregation on ${field} failed: ${e?.message ?? e}`); continue;
        }
        for (const b of r.aggregations?.u?.buckets ?? []) {
          const user = normalize('user', b.key); if (!user || isNoiseUser(user, s.ignore_users)) continue;
          const st = m.get(user) ?? { hosts: new Map(), hours: new Array(24).fill(0), total: 0, days: new Set<string>(), recentTs: now };
          st.total += b.doc_count;
          for (const hb of b.hosts?.buckets ?? []) { const hn = normalize('host', hb.key); if (hn) st.hosts.set(hn, (st.hosts.get(hn) ?? 0) + hb.doc_count); }
          for (const hb of b.hours?.buckets ?? []) { const h = Number(hb.key); if (h >= 0 && h < 24) st.hours[h] += hb.doc_count; }
          for (const db of b.days?.buckets ?? []) st.days.add(String(db.key_as_string ?? db.key).slice(0, 10));
          m.set(user, st);
        }
      }
      return m;
    };
    const recent = await collect(recentFrom, nowIso);
    const base = recent.size ? await collect(baseFrom, recentFrom) : new Map<string, UStat>();
    const hostUsersBase = new Map<string, Set<string>>();
    for (const [u, st] of base) for (const h of st.hosts.keys()) (hostUsersBase.get(h) ?? hostUsersBase.set(h, new Set()).get(h)!).add(u);
    for (const [u, st] of recent) {
      const b = base.get(u);
      if (b && b.total >= 5) {
        for (const [h, c] of st.hosts) if (!b.hosts.has(h)) {
          out.push(mk('user', u, 'new_host_for_user', 'medium', now, { host: h, logins: c, known_hosts: [...b.hosts.keys()].slice(0, 20) }, `${u} logged in to ${h} for the first time (${b.hosts.size} known host${b.hosts.size === 1 ? '' : 's'})`, h));
        }
        if (b.total >= 30 && b.days.size >= 5 && this.scriptsOk) {
          const odd = [] as number[];
          for (let h = 0; h < 24; h++) if (st.hours[h] > 0 && b.hours[h] / b.total < 0.02) odd.push(h);
          if (odd.length) {
            const usual = b.hours.map((c, h) => [h, c] as const).filter(([, c]) => c > 0).sort((x, y) => y[1] - x[1]).slice(0, 4).map(([h, c]) => `${String(h).padStart(2, '0')}:00 ×${c}`).join(', ');
            const hh = odd.map((h) => `${String(h).padStart(2, '0')}:00`).join(', ');
            out.push(mk('user', u, 'unusual_hour', odd.length >= 3 ? 'medium' : 'low', now, { hours: odd, logins: odd.reduce((a, h) => a + st.hours[h], 0), baseline_logins: b.total, baseline_days: b.days.size, usual_hours: usual, tz },
              `${u} logged in at ${hh} (${tz}), hours the account never used in ${b.days.size} days of history (usual: ${usual})`));
          }
        }
      }
      for (const [h, c] of st.hosts) {
        const known = hostUsersBase.get(h);
        if (known && known.size >= 2 && !known.has(u)) {
          out.push(mk('host', h, 'new_user_on_host', 'low', now, { user: u, logins: c, known_users: known.size }, `${u} logged in to ${h}, which ${known.size} other accounts use and this one never did`, u));
        }
      }
    }

    // 3. Volume spikes and never-seen detections, users and hosts
    for (const type of ['user', 'host'] as EntityType[]) {
      for (const field of FIELDS[type]) {
        let rec: any;
        try {
          rec = await this.search(pattern, {
            query: { bool: { filter: [{ range: { timestamp: { gte: recentFrom } } }, { range: { 'rule.level': { gte: s.min_level } } }, { exists: { field } }] } },
            aggs: { e: { terms: { field, size: 300 }, aggs: { rules: { filter: { range: { 'rule.level': { gte: 7 } } }, aggs: { ids: { terms: { field: 'rule.id', size: 100 }, aggs: { lvl: { max: { field: 'rule.level' } }, desc: { terms: { field: 'rule.description', size: 1 } } } } } } } } },
          });
        } catch (e: any) { this.logger.warn(`socblitzUeba: recent aggregation on ${field} failed: ${e?.message ?? e}`); continue; }
        const recentB: any[] = rec.aggregations?.e?.buckets ?? [];
        if (!recentB.length) continue;
        let bas: any;
        try {
          bas = await this.search(pattern, {
            query: { bool: { filter: [{ range: { timestamp: { gte: baseFrom, lt: recentFrom } } }, { range: { 'rule.level': { gte: s.min_level } } }, { terms: { [field]: recentB.map((b) => b.key) } }] } },
            aggs: { e: { terms: { field, size: 300 }, aggs: { days: { date_histogram: { field: 'timestamp', fixed_interval: '1d', min_doc_count: 0, extended_bounds: { min: baseFrom, max: recentFrom } } }, rules: { filter: { range: { 'rule.level': { gte: 7 } } }, aggs: { ids: { terms: { field: 'rule.id', size: 200 } } } } } } },
          });
        } catch (e: any) { this.logger.warn(`socblitzUeba: baseline aggregation on ${field} failed: ${e?.message ?? e}`); continue; }
        const baseB = new Map<string, any>((bas.aggregations?.e?.buckets ?? []).map((b: any) => [String(b.key), b]));
        for (const rb of recentB) {
          const name = normalize(type, rb.key); if (!name || (type === 'user' && isNoiseUser(name, s.ignore_users))) continue;
          const bb = baseB.get(String(rb.key)); if (!bb) continue;
          const days: number[] = (bb.days?.buckets ?? []).map((d: any) => d.doc_count);
          if (days.length >= 7) {
            const mean = days.reduce((a, c) => a + c, 0) / days.length;
            const sd = Math.sqrt(days.reduce((a, c) => a + (c - mean) ** 2, 0) / days.length);
            const c24 = rb.doc_count;
            if (c24 > 20 && c24 > mean + 3 * sd && c24 > 2 * mean) {
              out.push(mk(type, name, 'volume_spike', c24 > mean + 6 * sd ? 'medium' : 'low', now, { alerts_24h: c24, baseline_mean: Math.round(mean), baseline_sd: Math.round(sd), field }, `${name}: ${c24} alerts in 24 h vs a daily average of ${Math.round(mean)} (σ ${Math.round(sd)})`));
            }
          }
          const known = new Set((bb.rules?.ids?.buckets ?? []).map((x: any) => String(x.key)));
          if (known.size) {
            for (const nb of rb.rules?.ids?.buckets ?? []) {
              if (!known.has(String(nb.key))) {
                const lvl = nb.lvl?.value ?? 0;
                out.push(mk(type, name, 'new_rule_for_entity', lvl >= 12 ? 'high' : lvl >= 10 ? 'medium' : 'low', now, { rule_id: nb.key, level: lvl, description: nb.desc?.buckets?.[0]?.key, count: nb.doc_count, field }, `${name}: "${nb.desc?.buckets?.[0]?.key ?? nb.key}" (level ${lvl}) fired ${nb.doc_count}× — never seen for this ${type} in ${s.baseline_days} days`, String(nb.key)));
              }
            }
          }
        }
      }
    }
    return out;
  }
}

export const anomalyLabel = (k: AnomalyKind) => ANOMALY_LABEL[k] ?? k;
