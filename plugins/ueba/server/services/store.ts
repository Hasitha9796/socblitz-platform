/*
 * Plugin-owned documents live in the indexer under wazuh-ueba-*: the
 * dashboard's internal user (kibanaserver) may write to `wazuh-*` through
 * the stock role manage_wazuh_index, so the engine (no browser session) can
 * persist without touching the security configuration.
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';

export const INDEX = {
  latest: 'wazuh-ueba-latest',        // one doc per entity, overwritten each refresh
  snapshots: 'wazuh-ueba-snapshots',  // one doc per entity per refresh (trend), pruned
  anomalies: 'wazuh-ueba-anomalies',
  watchlist: 'wazuh-ueba-watchlist',
  settings: 'wazuh-ueba-settings',
} as const;

const kw = { type: 'keyword' } as const;
const date = { type: 'date' } as const;
const num = { type: 'long' } as const;
const flt = { type: 'float' } as const;
const bool = { type: 'boolean' } as const;
const obj = { type: 'object', enabled: false } as const;

const entityProps = {
  id: kw, type: kw, name: kw, aliases: kw, score: flt, band: kw, raw: flt, alerts: num, alerts_24h: num, max_level: num,
  tactics: kw, related: kw, countries: kw, auth_failed: num, auth_success: num, anomalies_open: num,
  first_seen: date, last_seen: date, computed_at: date, previous_band: kw, watchlisted: bool,
  bonus: obj, by_level: obj, top_rules: obj,
};

const MAPPINGS: Record<string, any> = {
  [INDEX.latest]: { properties: entityProps },
  [INDEX.snapshots]: { properties: { id: kw, entity_id: kw, type: kw, name: kw, score: flt, band: kw, alerts: num, computed_at: date } },
  [INDEX.anomalies]: {
    properties: {
      id: kw, entity_type: kw, entity: kw, kind: kw, severity: kw, timestamp: date, summary: { type: 'text' }, evidence: obj,
      status: kw, acknowledged_by: kw, acknowledged_at: date, forwarded: bool,
    },
  },
  [INDEX.watchlist]: { properties: { id: kw, entity_type: kw, entity: kw, note: { type: 'text' }, added_by: kw, added_at: date } },
  [INDEX.settings]: { properties: { id: kw, updated_at: date, updated_by: kw }, dynamic: false },
};

export class Store {
  private ready = false;

  constructor(readonly client: OpenSearchClient, private readonly logger: Logger) {}

  async ensureIndices(): Promise<void> {
    if (this.ready) return;
    for (const [index, mappings] of Object.entries(MAPPINGS)) {
      const exists = await this.client.indices.exists({ index });
      if (!exists.body) {
        try {
          await this.client.indices.create({ index, body: { settings: { number_of_shards: 1, number_of_replicas: 0 }, mappings } } as any);
          this.logger.info(`socblitzUeba: created index ${index}`);
        } catch (e: any) {
          if (!/resource_already_exists/.test(e?.message ?? '')) throw e;
        }
      }
    }
    this.ready = true;
  }

  async get<T>(index: string, id: string): Promise<T | undefined> {
    try {
      const r = await this.client.get({ index, id });
      return (r.body as any)?._source as T;
    } catch (e: any) {
      if (e?.meta?.statusCode === 404 || e?.statusCode === 404) return undefined;
      throw e;
    }
  }

  async put<T extends { id: string }>(index: string, doc: T, refresh = true): Promise<T> {
    await this.ensureIndices();
    await this.client.index({ index, id: doc.id, body: doc, refresh } as any);
    return doc;
  }

  /** Index many docs (id field = _id). Returns how many were written. */
  async bulk<T extends { id: string }>(index: string, docs: T[], opts: { createOnly?: boolean } = {}): Promise<number> {
    await this.ensureIndices();
    let written = 0;
    for (let i = 0; i < docs.length; i += 500) {
      const chunk = docs.slice(i, i + 500);
      const body = chunk.flatMap((d) => [opts.createOnly ? { create: { _index: index, _id: d.id } } : { index: { _index: index, _id: d.id } }, d]);
      const r = await this.client.bulk({ body, refresh: true } as any);
      for (const item of (r.body as any).items ?? []) {
        const op = item.index ?? item.create;
        if (op && op.status < 300) written++;
        else if (op && op.status !== 409) this.logger.warn(`socblitzUeba: bulk ${index} ${op.status}: ${JSON.stringify(op.error).slice(0, 200)}`);
      }
    }
    return written;
  }

  async delete(index: string, id: string): Promise<void> {
    try {
      await this.client.delete({ index, id, refresh: true } as any);
    } catch (e: any) {
      if (e?.meta?.statusCode !== 404 && e?.statusCode !== 404) throw e;
    }
  }

  async deleteByQuery(index: string, query: any): Promise<number> {
    await this.ensureIndices();
    const r = await this.client.deleteByQuery({ index, body: { query }, refresh: true, conflicts: 'proceed' } as any);
    return (r.body as any)?.deleted ?? 0;
  }

  async search<T>(index: string, body: any, size = 500): Promise<T[]> {
    await this.ensureIndices();
    const r = await this.client.search({ index, size, body, ignore_unavailable: true } as any);
    return ((r.body as any)?.hits?.hits ?? []).map((h: any) => h._source as T);
  }

  async count(index: string, query: any): Promise<number> {
    await this.ensureIndices();
    const r = await this.client.count({ index, body: { query }, ignore_unavailable: true } as any);
    return (r.body as any)?.count ?? 0;
  }

  async agg(index: string, body: any): Promise<any> {
    await this.ensureIndices();
    const r = await this.client.search({ index, size: 0, body, ignore_unavailable: true } as any);
    return (r.body as any)?.aggregations ?? {};
  }
}

export const newId = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
