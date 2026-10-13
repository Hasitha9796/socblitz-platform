/*
 * Plugin-owned documents live in the indexer under wazuh-socblitz-workflow-*: the
 * dashboard's internal user (kibanaserver) may write to `wazuh-*` through the
 * stock role manage_wazuh_index, so the engine (no browser session) can
 * persist without touching the security configuration.
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';

export const INDEX = {
  workflows: 'wazuh-socblitz-workflow-workflows',
  runs: 'wazuh-socblitz-workflow-runs',
  settings: 'wazuh-socblitz-workflow-settings', // settings doc + engine state doc
} as const;

const kw = { type: 'keyword' } as const;
const date = { type: 'date' } as const;
const num = { type: 'long' } as const;
const bool = { type: 'boolean' } as const;
const obj = { type: 'object', enabled: false } as const;
const txt = { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 512 } } } as const;

const MAPPINGS: Record<string, any> = {
  [INDEX.workflows]: {
    properties: {
      id: kw, name: txt, description: { type: 'text' }, enabled: bool, containment: kw, trigger: obj, steps: obj, manual_minutes: num,
      template_id: kw, tags: kw, version: num, created_at: date, created_by: kw, updated_at: date, updated_by: kw, last_run_at: date, runs_total: num,
    },
  },
  [INDEX.runs]: {
    properties: {
      id: kw, workflow_id: kw, workflow_name: kw, workflow_version: num, steps_snapshot: obj, containment: kw,
      trigger: { properties: { kind: kw, alert_id: kw, alert_index: kw, rule_id: kw, rule_description: { type: 'text' }, level: num, agent: kw, started_by: kw } },
      alert: obj, throttle_key: kw, status: kw, outcome: kw, started_at: date, finished_at: date, updated_at: date,
      results: obj, vars: obj, case: { properties: { id: kw, case_number: kw } }, pending: obj, resume_at: date, error: { type: 'text' },
      actions_live: num, actions_simulated: num, manual_minutes: num, contained_at: date,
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
      if (!exists.body) {
        try {
          await this.client.indices.create({ index, body: { settings: { number_of_shards: 1, number_of_replicas: 0 }, mappings } } as any);
          this.logger.info(`socblitzWorkflow: created index ${index}`);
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
