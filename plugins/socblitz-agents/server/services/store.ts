/*
 * Plugin-owned documents (scripts, jobs, job runs, monitor settings and
 * events) live in the indexer, in indices named wazuh-socblitz-agents-*: the
 * dashboard's internal user (kibanaserver) is granted full access to
 * `wazuh-*` by the stock Wazuh security config (role manage_wazuh_index),
 * and nothing else, so that prefix is what makes server-side writes — the
 * scheduler has no browser session — possible without touching the
 * security configuration.
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';

export const INDEX = {
  scripts: 'wazuh-socblitz-agents-scripts',
  jobs: 'wazuh-socblitz-agents-jobs',
  runs: 'wazuh-socblitz-agents-runs',
  settings: 'wazuh-socblitz-agents-settings',
  events: 'wazuh-socblitz-agents-monitor-events',
} as const;

const kw = { type: 'keyword' } as const;
const date = { type: 'date' } as const;
const text = { type: 'text' } as const;
const bool = { type: 'boolean' } as const;
const num = { type: 'long' } as const;

const MAPPINGS: Record<string, any> = {
  [INDEX.scripts]: {
    properties: {
      id: kw, name: text, description: text, shell: kw, os: kw,
      content: { type: 'text', index: false }, timeout_seconds: num,
      created_at: date, updated_at: date, created_by: kw, updated_by: kw,
    },
  },
  [INDEX.jobs]: {
    properties: {
      id: kw, name: text, description: text, script_id: kw, script_name: kw,
      targets: { properties: { mode: kw, agents: kw, groups: kw } },
      schedule: { properties: { type: kw, at: date, every_minutes: num, cron: kw } },
      enabled: bool, created_at: date, updated_at: date, created_by: kw,
      last_run_at: date, last_run_status: kw, next_run_at: date,
    },
  },
  [INDEX.runs]: {
    properties: {
      id: kw, job_id: kw, job_name: kw, script_id: kw, script_name: kw, shell: kw,
      trigger: kw, started_by: kw, started_at: date, finished_at: date, status: kw,
      targets_total: num, targets_done: num, targets_failed: num,
      targets: {
        type: 'object',
        properties: {
          agent_id: kw, hostname: kw, os: kw, client_id: kw, flow_id: kw, state: kw,
          return_code: num, stdout: { type: 'text', index: false }, stderr: { type: 'text', index: false },
          error: { type: 'text', index: false }, started_at: date, finished_at: date,
        },
      },
    },
  },
  [INDEX.settings]: { dynamic: true, properties: { updated_at: date } },
  [INDEX.events]: {
    properties: {
      id: kw, timestamp: date, client_id: kw, hostname: kw, agent_id: kw, metric: kw, mount: kw,
      value: num, threshold: num, state: kw, forwarded: bool, forward_error: text,
    },
  },
};

export class Store {
  private ready = false;

  constructor(private readonly client: OpenSearchClient, private readonly logger: Logger) {}

  /** Create any missing index. Idempotent; called at start and before writes. */
  async ensureIndices(): Promise<void> {
    if (this.ready) return;
    for (const [index, mappings] of Object.entries(MAPPINGS)) {
      const exists = await this.client.indices.exists({ index });
      if (!exists.body) {
        try {
          await this.client.indices.create({
            index,
            body: { settings: { number_of_shards: 1, number_of_replicas: 0, 'index.hidden': false }, mappings },
          } as any);
          this.logger.info(`socblitzAgents: created index ${index}`);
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

  async put<T extends { id: string }>(index: string, doc: T): Promise<T> {
    await this.ensureIndices();
    await this.client.index({ index, id: doc.id, body: doc, refresh: true } as any);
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
}

export const newId = () =>
  `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
