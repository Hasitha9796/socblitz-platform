/*
 * Threshold evaluation for SocBlitz.Monitor.Stats samples.
 *
 * Every tick the latest sample of every client is compared with the
 * thresholds in the settings document. A metric has to be over its
 * threshold for `sustained_samples` consecutive ticks before a "breach"
 * event is recorded (and, if enabled, forwarded to the Wazuh manager); the
 * next tick under the threshold records "recovered". State is in memory —
 * after a dashboard restart a still-breached host raises one fresh event,
 * which is the honest thing to do.
 *
 * Forwarding uses the manager API's POST /events, so the breach goes
 * through analysisd and becomes a real alert (rules in
 * tuning/socblitz-monitor-rules.xml, ids 100900–100905) with all the usual
 * integrations behind it.
 */
import type { Logger } from '../../../../src/core/server';
import { MonitorSettings, MonitorEvent, MonitorMetric, DEFAULT_MONITOR_SETTINGS, FleetStatsRow } from '../../common';
import { Store, INDEX, newId } from './store';
import { ManagerApi } from './manager';
import type { RemoteService } from './remote';
import type { ForensicsContract, WazuhMonitoringAgent } from '../types';
import type { OpenSearchClient } from '../../../../src/core/server';

const SETTINGS_ID = 'monitor';

interface MetricState { over: number; breached: boolean }

export class MonitorService {
  private timer?: NodeJS.Timeout;
  private ticking = false;
  /** key = client_id|metric|mount */
  private readonly state = new Map<string, MetricState>();
  private agentByHost = new Map<string, string>();
  private agentsRefreshedAt = 0;

  constructor(
    private readonly store: Store,
    private readonly manager: ManagerApi,
    private readonly remote: RemoteService | undefined,
    private readonly forensics: ForensicsContract | undefined,
    private readonly internalClient: OpenSearchClient,
    private readonly logger: Logger
  ) {}

  async settings(): Promise<MonitorSettings> {
    const s = await this.store.get<MonitorSettings & { id: string }>(INDEX.settings, SETTINGS_ID);
    return { ...DEFAULT_MONITOR_SETTINGS, ...(s ?? {}) };
  }

  async saveSettings(next: MonitorSettings, by: string): Promise<MonitorSettings> {
    const s: MonitorSettings & { id: string } = { ...DEFAULT_MONITOR_SETTINGS, ...next, id: SETTINGS_ID, updated_at: new Date().toISOString(), updated_by: by };
    await this.store.put(INDEX.settings, s);
    if (this.remote?.available) await this.remote.setMonitoring(s.enabled, s.frequency_seconds);
    if (!s.enabled) this.state.clear();
    return s;
  }

  listEvents = (limit = 200, clientId?: string) =>
    this.store.search<MonitorEvent>(
      INDEX.events,
      { query: clientId ? { term: { client_id: clientId } } : { match_all: {} }, sort: [{ timestamp: { order: 'desc' } }] },
      limit
    );

  /** Fleet rows with the Wazuh agent id attached where the hostname joins. */
  async fleet(settings?: MonitorSettings): Promise<FleetStatsRow[]> {
    if (!this.remote?.available) return [];
    const s = settings ?? (await this.settings());
    const rows = await this.remote.fleetLatest(Math.max(600, s.frequency_seconds * 10));
    await this.refreshAgentMap();
    const staleAfter = s.frequency_seconds * 3;
    const nowS = Date.now() / 1000;
    return rows.map((r) => ({
      ...r,
      agent_id: this.agentByHost.get(shortHost(r.client.hostname)) ?? this.agentByHost.get(shortHost(r.client.fqdn)),
      stale: !r.sample || nowS - r.sample.timestamp > staleAfter,
    }));
  }

  private async refreshAgentMap() {
    if (Date.now() - this.agentsRefreshedAt < 5 * 60 * 1000 || !this.forensics) return;
    try {
      const agents: WazuhMonitoringAgent[] = await this.forensics.wazuh.listAgents(this.internalClient);
      this.agentByHost = new Map(agents.map((a) => [shortHost(a.name), a.id]));
      this.agentsRefreshedAt = Date.now();
    } catch (e: any) {
      this.logger.debug(`socblitzAgents: agent map refresh failed: ${e?.message ?? e}`);
    }
  }

  // ---- evaluation -----------------------------------------------------

  start(intervalSeconds: number) {
    this.stop();
    this.timer = setInterval(() => this.tick().catch((e) => this.logger.warn(`socblitzAgents: monitor tick failed: ${e?.message ?? e}`)), intervalSeconds * 1000);
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  private async tick() {
    if (this.ticking || !this.remote?.available) return;
    this.ticking = true;
    try {
      const s = await this.settings();
      if (!s.enabled) return;
      const rows = await this.fleet(s);
      const events: MonitorEvent[] = [];
      const seen = new Set<string>();
      for (const r of rows) {
        if (!r.sample || r.stale) continue;
        const checks: Array<{ metric: MonitorMetric; mount?: string; value: number; threshold: number }> = [
          { metric: 'cpu', value: r.sample.cpu_percent, threshold: s.cpu_percent },
          { metric: 'memory', value: r.sample.mem_used_percent, threshold: s.mem_percent },
          ...r.sample.disks.map((d) => ({ metric: 'disk' as MonitorMetric, mount: d.mount, value: d.used_percent, threshold: s.disk_percent })),
        ];
        for (const c of checks) {
          const key = `${r.client.client_id}|${c.metric}|${c.mount ?? ''}`;
          seen.add(key);
          const st = this.state.get(key) ?? { over: 0, breached: false };
          if (c.value >= c.threshold) {
            st.over += 1;
            if (!st.breached && st.over >= Math.max(1, s.sustained_samples)) {
              st.breached = true;
              events.push(this.event(r, c, 'breach'));
            }
          } else {
            st.over = 0;
            if (st.breached) {
              st.breached = false;
              events.push(this.event(r, c, 'recovered'));
            }
          }
          this.state.set(key, st);
        }
      }
      for (const key of [...this.state.keys()]) if (!seen.has(key) && !this.state.get(key)?.breached) this.state.delete(key);
      if (!events.length) return;

      if (s.alert_to_wazuh) {
        try {
          await this.manager.ingestEvents(events.map((e) => JSON.stringify({ socblitz: this.toWazuhEvent(e) })));
          for (const e of events) e.forwarded = true;
        } catch (err: any) {
          const msg = err?.message ?? String(err);
          this.logger.warn(`socblitzAgents: could not forward ${events.length} monitor event(s) to the Wazuh manager: ${msg}`);
          for (const e of events) e.forward_error = msg;
        }
      }
      for (const e of events) await this.store.put(INDEX.events, e);
      this.logger.info(`socblitzAgents: ${events.length} monitor event(s): ${events.map((e) => `${e.hostname} ${e.metric}${e.mount ? ` ${e.mount}` : ''} ${e.state} ${e.value}%`).join('; ')}`);
    } finally {
      this.ticking = false;
    }
  }

  private event(r: FleetStatsRow, c: { metric: MonitorMetric; mount?: string; value: number; threshold: number }, state: MonitorEvent['state']): MonitorEvent {
    return {
      id: newId(),
      timestamp: new Date().toISOString(),
      client_id: r.client.client_id,
      hostname: r.hostname,
      agent_id: r.agent_id,
      metric: c.metric,
      mount: c.mount,
      value: c.value,
      threshold: c.threshold,
      state,
      forwarded: false,
    };
  }

  /** The JSON the manager's decoder turns into socblitz.* fields for the rules in tuning/. */
  private toWazuhEvent(e: MonitorEvent) {
    return {
      type: 'monitor',
      metric: e.metric,
      state: e.state,
      value: e.value,
      threshold: e.threshold,
      mount: e.mount ?? '',
      host: e.hostname,
      agent_id: e.agent_id ?? '',
      client_id: e.client_id,
      message: `${e.hostname}: ${e.metric}${e.mount ? ` ${e.mount}` : ''} ${e.state === 'breach' ? 'above' : 'back under'} ${e.threshold}% (${e.value}%)`,
    };
  }
}

const shortHost = (h: string) => (h || '').trim().toLowerCase().split('.')[0];
