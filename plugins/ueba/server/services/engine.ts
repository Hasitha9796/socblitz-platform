/*
 * The refresh cycle: score every active entity, detect anomalies, persist
 * (latest + snapshot + anomalies), and forward what matters to the Wazuh
 * manager as events so risk changes become real alerts (rules
 * tuning/socblitz-ueba-tuning.xml, ids 100700-100719).
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';
import { Anomaly, Band, BANDS, DEFAULT_SETTINGS, EngineStatus, EntityScore, ENTITY_TYPES, ScoreSnapshot, UebaSettings, WatchlistEntry } from '../../common';
import { INDEX, Store } from './store';
import { Scoring } from './scoring';
import { AnomalyDetector } from './anomalies';
import type { ManagerApi } from './manager';

const bandRank = (b?: Band) => (b ? BANDS.length - BANDS.indexOf(b) : 0);

export class Engine {
  readonly store: Store;
  private readonly scoring: Scoring;
  private readonly detector: AnomalyDetector;
  private timer?: NodeJS.Timeout;
  private running = false;
  private lastRefresh?: string;
  private lastDuration?: number;
  private lastError?: string;
  private nextRefresh?: string;
  private entities = 0;

  constructor(
    client: OpenSearchClient,
    private readonly manager: ManagerApi,
    private readonly logger: Logger,
    private readonly opts: { pattern: string; scheduler: boolean; maxEntities: number }
  ) {
    this.store = new Store(client, logger);
    this.scoring = new Scoring(client, logger);
    this.detector = new AnomalyDetector(client, logger);
  }

  get pattern() { return this.opts.pattern; }

  async settings(): Promise<UebaSettings> {
    const s = await this.store.get<UebaSettings>(INDEX.settings, 'settings');
    return { ...DEFAULT_SETTINGS, ...(s ?? {}), bands: { ...DEFAULT_SETTINGS.bands, ...(s?.bands ?? {}) } };
  }

  async start() {
    await this.store.ensureIndices().catch((e) => this.logger.warn(`socblitzUeba: indices not ready yet: ${e?.message ?? e}`));
    if (!this.opts.scheduler) return;
    const loop = async () => {
      const s = await this.settings().catch(() => DEFAULT_SETTINGS);
      await this.refresh().catch(() => undefined);
      const ms = Math.max(5, s.refresh_minutes) * 60e3;
      this.nextRefresh = new Date(Date.now() + ms).toISOString();
      this.timer = setTimeout(loop, ms);
    };
    // first run shortly after start, when the indexer is usually reachable
    this.timer = setTimeout(loop, 20e3);
    this.nextRefresh = new Date(Date.now() + 20e3).toISOString();
  }

  stop() { if (this.timer) clearTimeout(this.timer); }

  status(): EngineStatus {
    return { scheduler: this.opts.scheduler, running: this.running, last_refresh: this.lastRefresh, last_duration_ms: this.lastDuration, last_error: this.lastError, next_refresh: this.nextRefresh, alerts_pattern: this.opts.pattern, entities: this.entities };
  }

  /** One full cycle. Safe to call concurrently (second caller is a no-op). */
  async refresh(): Promise<EngineStatus> {
    if (this.running) return this.status();
    this.running = true;
    const t0 = Date.now();
    try {
      const s = await this.settings();
      const now = Date.now();
      const watch = await this.store.search<WatchlistEntry>(INDEX.watchlist, { query: { match_all: {} } }, 2000);
      const watchIds = new Set(watch.map((w) => `${w.entity_type}:${w.entity}`));
      const prevDocs = await this.store.search<EntityScore>(INDEX.latest, { query: { match_all: {} }, _source: ['id', 'band'] }, 10000);
      const previous = new Map(prevDocs.map((p) => [p.id, p.band]));

      // anomalies first: open ones feed the score
      const found = await this.detector.detect(this.opts.pattern, s, now);
      const created = found.length ? await this.store.bulk(INDEX.anomalies, found, { createOnly: true }) : 0;
      const openAgg = await this.store.agg(INDEX.anomalies, { query: { bool: { filter: [{ term: { status: 'open' } }, { range: { timestamp: { gte: `now-${s.window_days}d` } } }] } }, aggs: { e: { multi_terms: { terms: [{ field: 'entity_type' }, { field: 'entity' }], size: 10000 } } } });
      const openMap = new Map<string, number>((openAgg.e?.buckets ?? []).map((b: any) => [`${b.key[0]}:${b.key[1]}`, b.doc_count]));

      const all: EntityScore[] = [];
      for (const type of ENTITY_TYPES) {
        const merged = await this.scoring.compute(this.opts.pattern, type, s, now, this.opts.maxEntities);
        all.push(...this.scoring.score(type, merged, s, now, openMap, watchIds, previous));
      }
      const computedAt = new Date(now).toISOString();
      await this.store.bulk(INDEX.latest, all);
      // entities that dropped out of the window disappear from "latest"
      await this.store.deleteByQuery(INDEX.latest, { range: { computed_at: { lt: computedAt } } });
      const snaps: ScoreSnapshot[] = all.filter((e) => e.score >= s.bands.low).map((e) => ({ id: `${e.id}:${now}`, entity_id: e.id, type: e.type, name: e.name, score: e.score, band: e.band, alerts: e.alerts, computed_at: computedAt }));
      if (snaps.length) await this.store.bulk(INDEX.snapshots, snaps);
      await this.store.deleteByQuery(INDEX.snapshots, { range: { computed_at: { lt: `now-${s.baseline_days}d` } } });
      await this.store.deleteByQuery(INDEX.anomalies, { bool: { filter: [{ term: { status: 'acknowledged' } }, { range: { timestamp: { lt: `now-${s.baseline_days * 3}d` } } }] } });

      await this.forward(all, found.filter((a) => a), created, s, watchIds);
      this.entities = all.length;
      this.lastError = undefined;
      this.lastRefresh = computedAt;
      this.logger.info(`socblitzUeba: refresh done — ${all.length} entities, ${created} new anomalies, ${Date.now() - t0} ms`);
    } catch (e: any) {
      this.lastError = e?.message ?? String(e);
      this.logger.error(`socblitzUeba: refresh failed: ${this.lastError}`);
    } finally {
      this.lastDuration = Date.now() - t0;
      this.running = false;
    }
    return this.status();
  }

  /** Feed risk-band escalations and notable anomalies to the manager as {"socblitz_ueba": …} events. */
  private async forward(all: EntityScore[], found: Anomaly[], created: number, s: UebaSettings, watchIds: Set<string>) {
    if (!s.alert_to_wazuh) return;
    const events: string[] = [];
    for (const e of all) {
      const rose = bandRank(e.band) > bandRank(e.previous_band);
      if (rose && s.alert_bands.includes(e.band)) {
        events.push(JSON.stringify({ socblitz_ueba: {
          type: 'risk', entity_type: e.type, entity: e.name, score: e.score, band: e.band, previous_band: e.previous_band ?? 'none',
          alerts: e.alerts, max_level: e.max_level, tactics: e.tactics.join(','), reasons: e.bonus.map((b) => b.reason).join('; '),
          watchlisted: watchIds.has(e.id), message: `${e.type} ${e.name} risk ${e.previous_band ?? 'none'} → ${e.band} (${e.score}/100): ${e.top_rules[0]?.description ?? ''}`,
        } }));
      }
    }
    if (created) {
      // only anomalies this cycle actually created (createOnly skipped the rest)
      const ids = found.map((a) => a.id);
      const fresh = await this.store.search<Anomaly>(INDEX.anomalies, { query: { bool: { filter: [{ terms: { id: ids } }, { bool: { must_not: { term: { forwarded: true } } } }] } } }, 1000);
      for (const a of fresh) {
        if (!s.alert_anomaly_severity.includes(a.severity)) continue;
        events.push(JSON.stringify({ socblitz_ueba: {
          type: 'anomaly', entity_type: a.entity_type, entity: a.entity, kind: a.kind, severity: a.severity, anomaly_id: a.id,
          watchlisted: watchIds.has(`${a.entity_type}:${a.entity}`), srcip: a.evidence?.srcip ?? '', country: a.evidence?.country ?? '', host: a.evidence?.host ?? a.evidence?.agent ?? '',
          message: a.summary,
        } }));
      }
      if (fresh.length) await this.store.bulk(INDEX.anomalies, fresh.map((a) => ({ ...a, forwarded: true })));
    }
    if (!events.length) return;
    try {
      await this.manager.ingestEvents(events);
      this.logger.info(`socblitzUeba: forwarded ${events.length} event(s) to the manager`);
    } catch (e: any) {
      this.logger.warn(`socblitzUeba: could not forward events to the manager: ${e?.message ?? e}`);
    }
  }
}
