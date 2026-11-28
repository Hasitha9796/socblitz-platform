/*
 * Plugin-owned documents live in the indexer under wazuh-socblitz-analyst-*: the
 * dashboard's internal user (kibanaserver) may write to `wazuh-*` through the
 * stock role manage_wazuh_index, so the engine (no browser session) can
 * persist without touching the security configuration.
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';

export const INDEX = {
  incidents: 'wazuh-socblitz-analyst-incidents',
  clients: 'wazuh-socblitz-analyst-clients',
  settings: 'wazuh-socblitz-analyst-settings', // settings doc + engine state doc
} as const;

const kw = { type: 'keyword' } as const;
const date = { type: 'date' } as const;
const num = { type: 'long' } as const;
const dbl = { type: 'double' } as const;
const bool = { type: 'boolean' } as const;
const obj = { type: 'object', enabled: false } as const;
const txt = { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 512 } } } as const;

const MAPPINGS: Record<string, any> = {
  [INDEX.incidents]: {
    properties: {
      id: kw, key: kw, rule_id: kw, rule_description: txt, rule_level: num, rule_groups: kw, mitre: kw,
      agent: { properties: { id: kw, name: kw, ip: kw } }, client: kw, entity: { properties: { type: kw, value: kw } },
      first_seen: date, last_seen: date, alert_count: num, alerts: obj, sample: obj, status: kw,
      verdict: {
        properties: {
          classification: kw, confidence: dbl, severity: kw, category: kw, title: txt, summary: { type: 'text' }, reasoning: { type: 'text' },
          client_summary: { type: 'text' }, recommended_actions: { type: 'text' }, iocs: obj, mitre: kw, tuning_suggestion: { type: 'text' },
        },
      },
      trace: obj,
      usage: { properties: { model: kw, served_by: kw, input_tokens: num, output_tokens: num, cache_read_tokens: num, cache_write_tokens: num, turns: num, ms: num, cost: dbl } },
      precedent: { properties: { incident_id: kw, by: kw, label: kw } },
      case: { properties: { id: kw, case_number: kw, reused: bool } },
      email: { properties: { at: date, to: kw, subject: { type: 'text' }, ok: bool, error: { type: 'text' }, reason: kw } },
      feedback: { properties: { label: kw, by: kw, at: date, comment: { type: 'text' } } },
      decided_by: kw, note: { type: 'text' }, error: { type: 'text' }, created_at: date, updated_at: date, triaged_at: date,
      investigation: {
        properties: {
          status: kw, started_at: date, finished_at: date, started_by: kw, attack_status: kw, confidence: dbl,
          narrative: { type: 'text' }, root_cause: { type: 'text' }, impact: { type: 'text' }, error: { type: 'text' }, mitre: kw,
          timeline: obj, scope: obj, open_questions: obj, trace: obj,
          usage: { properties: { model: kw, served_by: kw, input_tokens: num, output_tokens: num, cache_read_tokens: num, cache_write_tokens: num, turns: num, ms: num, cost: dbl } },
        },
      },
      response: obj, response_pending: num,
    },
  },
  [INDEX.clients]: {
    properties: {
      id: kw, name: txt, emails: kw, agents: kw, groups: kw, min_email_severity: kw, notes: { type: 'text' }, enabled: bool, updated_at: date, updated_by: kw,
    },
  },
  [INDEX.settings]: { properties: { id: kw, updated_at: date, updated_by: kw }, dynamic: false },
};

export class Store {
  private ready = false;

  constructor(readonly client: OpenSearchClient, private readonly logger: Logger) {}

  async ensureIndices(): Promise<void> {
    if (this.ready) return;
    for (const [index, mappings] of Object.entries(MAPPINGS)) {
      const exists = await this.client.indices.exists({ index });
      if (exists.body) {
        // new fields of a plugin upgrade must be mapped before the first write, or dynamic mapping guesses them
        await this.client.indices.putMapping({ index, body: mappings } as any).catch((e: any) => this.logger.warn(`socblitzAnalyst: update mapping of ${index}: ${e?.message ?? e}`));
      } else {
        try {
          await this.client.indices.create({ index, body: { settings: { number_of_shards: 1, number_of_replicas: 0 }, mappings } } as any);
          this.logger.info(`socblitzAnalyst: created index ${index}`);
        } catch (e: any) {
          if (!/resource_already_exists/.test(e?.message ?? '')) throw e;
        }
      }
    }
    this.ready = true;
  }

  async get<T>(index: string, id: string): Promise<T | undefined> {
    await this.ensureIndices();
    try {
      const r = await this.client.get({ index, id });
      return (r.body as any)?._source as T;
    } catch (e: any) {
      if (e?.meta?.statusCode === 404 || e?.statusCode === 404) return undefined;
      throw e;
    }
  }

  async put<T extends { id: string }>(index: string, doc: T, refresh: boolean | 'wait_for' = true): Promise<T> {
    await this.ensureIndices();
    await this.client.index({ index, id: doc.id, body: doc, refresh } as any);
    return doc;
  }

  async delete(index: string, id: string): Promise<void> {
    try {
      await this.client.delete({ index, id, refresh: true } as any);
    } catch (e: any) {
      if (e?.meta?.statusCode !== 404 && e?.statusCode !== 404) throw e;
    }
  }

  async search<T>(index: string, body: any, size = 500): Promise<T[]> {
    await this.ensureIndices();
    const r = await this.client.search({ index, size, body, ignore_unavailable: true } as any);
    return ((r.body as any)?.hits?.hits ?? []).map((h: any) => h._source as T);
  }

  async page<T>(index: string, body: any, size: number, from: number): Promise<{ items: T[]; total: number }> {
    await this.ensureIndices();
    const r = await this.client.search({ index, size, from, body, ignore_unavailable: true, track_total_hits: true } as any);
    const hits = (r.body as any)?.hits ?? {};
    return { items: (hits.hits ?? []).map((h: any) => h._source as T), total: hits.total?.value ?? 0 };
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
