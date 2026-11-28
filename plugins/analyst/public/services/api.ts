import type { HttpSetup } from '../../../../src/core/public';
import { AnalystSettings, API_BASE, Classification, Client, EngineStatus, Incident, Overview } from '../../common';

type Query = Record<string, string | number | boolean | undefined>;
const q = (o: Query) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));
const enc = encodeURIComponent;

export interface Paged<T> { items: T[]; total: number }
export type StatusWithAccess = EngineStatus & { can_write: boolean };
export interface AgentRow { id: string; name: string; ip: string; status: string; groups: string[]; client?: string }
export interface EmailPreview { to: string[]; cc: string[]; subject: string; text: string; html: string }
export type ClientInput = Omit<Client, 'id' | 'updated_at' | 'updated_by'>;

export class AnalystApi {
  constructor(private readonly http: HttpSetup) {}
  private err(e: any): never { throw new Error(e?.body?.message ?? e?.message ?? String(e)); }
  private get<T>(path: string, query?: Query) { return this.http.get<T>(path, query ? { query: q(query) } : undefined).catch((e) => this.err(e)); }
  private post<T>(path: string, body?: any) { return this.http.post<T>(path, body === undefined ? undefined : { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private put<T>(path: string, body: any) { return this.http.put<T>(path, { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private del<T>(path: string) { return this.http.delete<T>(path).catch((e) => this.err(e)); }

  status = () => this.get<StatusWithAccess>(`${API_BASE}/status`);
  overview = () => this.get<Overview>(`${API_BASE}/overview`);

  incidents = (query: Query = {}) => this.get<Paged<Incident>>(`${API_BASE}/incidents`, query);
  incident = (id: string) => this.get<Incident>(`${API_BASE}/incidents/${enc(id)}`);
  emailPreview = (id: string) => this.get<EmailPreview>(`${API_BASE}/incidents/${enc(id)}/email`);
  feedback = (id: string, label: Classification, comment = '') => this.post<Incident>(`${API_BASE}/incidents/${enc(id)}/feedback`, { label, comment });
  retriage = (id: string) => this.post<Incident>(`${API_BASE}/incidents/${enc(id)}/retriage`);
  resendEmail = (id: string) => this.post<Incident>(`${API_BASE}/incidents/${enc(id)}/email`);
  investigate = (id: string) => this.post<Incident>(`${API_BASE}/incidents/${enc(id)}/investigate`);
  decideResponse = (id: string, action: string, decision: 'approved' | 'rejected', comment = '') =>
    this.post<Incident>(`${API_BASE}/incidents/${enc(id)}/response/${enc(action)}`, { decision, comment });

  clients = () => this.get<Client[]>(`${API_BASE}/clients`);
  createClient = (c: ClientInput) => this.post<Client>(`${API_BASE}/clients`, c);
  updateClient = (id: string, c: ClientInput) => this.put<Client>(`${API_BASE}/clients/${enc(id)}`, c);
  deleteClient = (id: string) => this.del<{ ok: true }>(`${API_BASE}/clients/${enc(id)}`);
  agents = () => this.get<AgentRow[]>(`${API_BASE}/agents`);

  settings = () => this.get<AnalystSettings>(`${API_BASE}/settings`);
  saveSettings = (s: Partial<AnalystSettings>) => this.put<AnalystSettings>(`${API_BASE}/settings`, s);
  testModel = (anthropic_api_key: string, model: string) => this.post<{ ok: boolean; error?: string; model?: string }>(`${API_BASE}/settings/test-model`, { anthropic_api_key, model });
  testEmail = (to: string) => this.post<{ ok: boolean; error?: string }>(`${API_BASE}/settings/test-email`, { to });
}
