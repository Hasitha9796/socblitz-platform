/*
 * Plugin-owned documents live in the indexer under wazuh-socblitz-patch-*: the
 * dashboard's internal user (kibanaserver) may write to `wazuh-*` through
 * the stock role manage_wazuh_index, so the engine (no browser session) can
 * persist without touching the security configuration.
 */
import type { OpenSearchClient, Logger } from '../../../../src/core/server';

export const INDEX = {
  hosts: 'wazuh-socblitz-patch-hosts',       // one doc per agent
  updates: 'wazuh-socblitz-patch-updates',   // one doc per agent × available update
  cves: 'wazuh-socblitz-patch-cves',         // one doc per CVE (fleet summary)
  jobs: 'wazuh-socblitz-patch-jobs',
  runs: 'wazuh-socblitz-patch-runs',
  settings: 'wazuh-socblitz-patch-settings',
  intel: 'wazuh-socblitz-patch-intel',             // one doc per fleet CVE: CISA KEV + FIRST EPSS
  exceptions: 'wazuh-socblitz-patch-exceptions',   // risk acceptances / false positives / mitigations
  remediations: 'wazuh-socblitz-patch-remediations', // CVE × host that went away (MTTR)
  history: 'wazuh-socblitz-patch-history',         // daily posture snapshot
} as const;

const kw = { type: 'keyword' } as const;
const date = { type: 'date' } as const;
const num = { type: 'long' } as const;
const flt = { type: 'float' } as const;
const bool = { type: 'boolean' } as const;
const obj = { type: 'object', enabled: false } as const;
const txt = { type: 'text', fields: { keyword: { type: 'keyword', ignore_above: 512 } } } as const;
const sev = { properties: { Critical: num, High: num, Medium: num, Low: num, Untriaged: num } } as const;
const prio = { properties: { P1: num, P2: num, P3: num, P4: num } } as const;

const MAPPINGS: Record<string, any> = {
  [INDEX.hosts]: {
    properties: {
      id: kw, agent_name: kw, ip: kw, agent_status: kw, groups: kw, os: kw, os_name: kw, kernel: kw, pkg_manager: kw, client_id: kw, client_online: bool,
      scanned_at: date, scan_error: { type: 'text' }, scan_duration_ms: num, updates_total: num, updates_security: num,
      reboot_required: bool, reboot_reason: { type: 'text' }, reboot_pending_since: date, last_boot: date,
      vulns: sev, vulns_total: num, vulns_overdue: sev, vulns_fixable: num, vulns_synced_at: date, oldest_vuln_at: date,
      score: flt, compliance: kw, deductions: obj, previous_compliance: kw, last_patched_at: date, sla_alerted_at: date, reboot_alerted_at: date, updated_at: date,
      running_kernel: kw, pending_kernel: kw, vulns_inactive_kernel: num, vulns_fixed_by_reboot: num, vulns_fix_not_offered: num, vulns_fix_esm: num, vulns_excepted: num,
      criticality: num, criticality_override: num, internet_facing: bool, owner: kw, risk: flt, risk_factors: obj, max_cve_risk: flt, kev_count: num, priority: prio,
    },
  },
  [INDEX.updates]: {
    properties: {
      id: kw, agent_id: kw, agent_name: kw, os: kw, name: kw, title: txt, kb: kw, current: kw, candidate: kw, security: bool, source: kw, arch: kw,
      size: num, categories: kw, cves: kw, max_severity: kw, first_seen: date, last_seen: date, excluded: bool, excluded_by: kw, excluded_note: { type: 'text' },
    },
  },
  [INDEX.cves]: {
    properties: {
      id: kw, severity: kw, score: flt, cvss_version: kw, description: { type: 'text' }, reference: kw, published_at: date, first_detected_at: date,
      hosts: kw, host_names: kw, hosts_count: num, packages: kw, fixable_hosts: num, sla_due_at: date, overdue: bool, under_evaluation: bool, synced_at: date,
      kev: bool, kev_added: date, kev_due: date, kev_ransomware: bool, kev_action: { type: 'text' }, epss: flt, epss_pct: flt,
      risk: flt, risk_factors: obj, priority: kw, max_criticality: num, reboot_fix_hosts: num, excepted_hosts: num, status: kw, kev_alerted_at: date, host_detected: obj,
    },
  },
  [INDEX.jobs]: {
    properties: {
      id: kw, name: txt, description: { type: 'text' }, targets: obj, selection: obj, reboot: kw, schedule: obj, enabled: bool,
      created_at: date, updated_at: date, created_by: kw, last_run_at: date, last_run_status: kw, next_run_at: date, rollout: obj, rollout_state: obj,
    },
  },
  [INDEX.runs]: {
    properties: {
      id: kw, kind: kw, job_id: kw, job_name: kw, ring: num, ring_name: kw, rollout_id: kw, selection: obj, reboot: kw, trigger: kw, started_by: kw, started_at: date, finished_at: date, status: kw,
      targets_total: num, targets_done: num, targets_failed: num, installed_total: num,
      // targets is a nested-ish array; only the agent id is indexed so "runs for host X" works
      targets: { type: 'object', properties: { agent_id: kw, hostname: kw, state: kw }, dynamic: false },
    },
  },
  [INDEX.settings]: { properties: { id: kw, updated_at: date, updated_by: kw }, dynamic: false },
  [INDEX.intel]: {
    properties: {
      id: kw, kev: bool, kev_added: date, kev_due: date, kev_ransomware: bool, kev_name: { type: 'text' }, kev_action: { type: 'text' }, kev_vendor: kw, kev_product: kw,
      epss: flt, epss_pct: flt, epss_date: kw, checked_at: date,
    },
  },
  [INDEX.exceptions]: {
    properties: {
      id: kw, cve: kw, agent_id: kw, agent_name: kw, package: kw, type: kw, reason: { type: 'text' }, expires_at: date, created_by: kw, created_at: date, expired_alerted_at: date,
    },
  },
  [INDEX.remediations]: {
    properties: {
      id: kw, cve: kw, agent_id: kw, agent_name: kw, severity: kw, priority: kw, kev: bool, detected_at: date, fixed_at: date, days: flt, within_sla: bool,
    },
  },
  [INDEX.history]: {
    properties: {
      id: kw, ts: date, cves: sev, priority: prio, kev: num, overdue: num, findings: num, hosts: num, hosts_compliant: num, avg_score: flt, fleet_risk: flt, excepted: num, inactive_kernel: num,
    },
  },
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
          this.logger.info(`socblitzPatch: created index ${index}`);
        } catch (e: any) {
          if (!/resource_already_exists/.test(e?.message ?? '')) throw e;
        }
      } else {
        // upgrades add fields to indices created by older versions (additive only, so this never conflicts)
        await this.client.indices.putMapping({ index, body: mappings } as any).catch((e: any) => this.logger.warn(`socblitzPatch: mapping update for ${index}: ${e?.message ?? e}`));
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
  async bulk<T extends { id: string }>(index: string, docs: T[]): Promise<number> {
    await this.ensureIndices();
    let written = 0;
    for (let i = 0; i < docs.length; i += 500) {
      const chunk = docs.slice(i, i + 500);
      const body = chunk.flatMap((d) => [{ index: { _index: index, _id: d.id } }, d]);
      const r = await this.client.bulk({ body, refresh: true } as any);
      for (const item of (r.body as any).items ?? []) {
        const op = item.index;
        if (op && op.status < 300) written++;
        else if (op) this.logger.warn(`socblitzPatch: bulk ${index} ${op.status}: ${JSON.stringify(op.error).slice(0, 200)}`);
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

  /** Search with the total hit count (for paged tables). */
  async page<T>(index: string, body: any, size: number, from: number): Promise<{ items: T[]; total: number }> {
    await this.ensureIndices();
    const r = await this.client.search({ index, size, from, body, ignore_unavailable: true, track_total_hits: true } as any);
    const hits = (r.body as any)?.hits ?? {};
    return { items: (hits.hits ?? []).map((h: any) => h._source as T), total: hits.total?.value ?? 0 };
  }

  /** Every document matching a query, via search_after (no 10k window limit). */
  async all<T>(index: string, query: any, fields?: string[], max = 200000): Promise<T[]> {
    await this.ensureIndices();
    const out: T[] = [];
    let after: any;
    for (;;) {
      const r = await this.client.search({
        index, size: 2000, ignore_unavailable: true,
        body: { query, sort: [{ _doc: 'asc' }], ...(after ? { search_after: after } : {}), ...(fields ? { _source: fields } : {}) },
      } as any);
      const hits = (r.body as any)?.hits?.hits ?? [];
      for (const h of hits) out.push(h._source as T);
      if (hits.length < 2000 || out.length >= max) break;
      after = hits[hits.length - 1].sort;
    }
    return out;
  }

  async count(index: string, query: any): Promise<number> {
    await this.ensureIndices();
    const r = await this.client.count({ index, body: { query }, ignore_unavailable: true } as any);
    return (r.body as any)?.count ?? 0;
  }

  async agg(index: string, body: any): Promise<any> {
    const r = await this.client.search({ index, size: 0, body, ignore_unavailable: true } as any);
    return (r.body as any)?.aggregations ?? {};
  }
}

export const newId = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
