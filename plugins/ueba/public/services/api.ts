import type { HttpSetup } from '../../../../src/core/public';
import { API_BASE, Anomaly, EngineStatus, EntityDetail, EntityScore, EntityType, Overview, UebaSettings, WatchlistEntry } from '../../common';

type Query = Record<string, string | number | boolean | undefined>;
const q = (o: Query) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));
const enc = encodeURIComponent;

export class UebaApi {
  constructor(private readonly http: HttpSetup) {}
  private err(e: any): never { throw new Error(e?.body?.message ?? e?.message ?? String(e)); }
  private get<T>(path: string, query?: Query) { return this.http.get<T>(path, query ? { query: q(query) } : undefined).catch((e) => this.err(e)); }
  private post<T>(path: string, body?: any) { return this.http.post<T>(path, body === undefined ? undefined : { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private put<T>(path: string, body: any) { return this.http.put<T>(path, { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private del<T>(path: string) { return this.http.delete<T>(path).catch((e) => this.err(e)); }

  status = () => this.get<EngineStatus>(`${API_BASE}/status`);
  overview = () => this.get<Overview>(`${API_BASE}/overview`);
  entities = (query: Query) => this.get<EntityScore[]>(`${API_BASE}/entities`, query);
  entity = (type: EntityType, name: string) => this.get<EntityDetail>(`${API_BASE}/entities/${enc(type)}/${enc(name)}`);
  anomalies = (query: Query) => this.get<Anomaly[]>(`${API_BASE}/anomalies`, query);
  ack = (id: string, acknowledged = true) => this.post<Anomaly>(`${API_BASE}/anomalies/${enc(id)}/ack`, { acknowledged });
  watchlist = () => this.get<WatchlistEntry[]>(`${API_BASE}/watchlist`);
  watch = (entity_type: EntityType, entity: string, note = '') => this.post<WatchlistEntry>(`${API_BASE}/watchlist`, { entity_type, entity, note });
  unwatch = (id: string) => this.del<{ ok: true }>(`${API_BASE}/watchlist/${enc(id)}`);
  settings = () => this.get<UebaSettings>(`${API_BASE}/settings`);
  saveSettings = (s: UebaSettings) => { const { id, updated_at, updated_by, ...body } = s; return this.put<UebaSettings>(`${API_BASE}/settings`, body); };
  refresh = () => this.post<EngineStatus>(`${API_BASE}/refresh`);
}
