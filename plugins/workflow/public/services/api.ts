import type { HttpSetup } from '../../../../src/core/public';
import { AlertSample, AlertTrigger, API_BASE, EngineStatus, Overview, Run, Template, Workflow, WorkflowInput, WorkflowSettings } from '../../common';

type Query = Record<string, string | number | boolean | undefined>;
const q = (o: Query) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));
const enc = encodeURIComponent;

export interface Paged<T> { items: T[]; total: number }
export type StatusWithAccess = EngineStatus & { can_write: boolean };
export type SettingsView = WorkflowSettings & { case_mode: 'in_process' | 'api' | 'none' };
export interface AlertRef { alert_index?: string; alert_id?: string; alert?: Record<string, any> }

export class WorkflowApi {
  constructor(private readonly http: HttpSetup) {}
  private err(e: any): never { throw new Error(e?.body?.message ?? e?.message ?? String(e)); }
  private get<T>(path: string, query?: Query) { return this.http.get<T>(path, query ? { query: q(query) } : undefined).catch((e) => this.err(e)); }
  private post<T>(path: string, body?: any) { return this.http.post<T>(path, body === undefined ? undefined : { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private put<T>(path: string, body: any) { return this.http.put<T>(path, { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private del<T>(path: string) { return this.http.delete<T>(path).catch((e) => this.err(e)); }

  status = () => this.get<StatusWithAccess>(`${API_BASE}/status`);
  overview = () => this.get<Overview>(`${API_BASE}/overview`);
  templates = () => this.get<Template[]>(`${API_BASE}/templates`);

  workflows = () => this.get<Workflow[]>(`${API_BASE}/workflows`);
  workflow = (id: string) => this.get<Workflow>(`${API_BASE}/workflows/${enc(id)}`);
  create = (w: WorkflowInput) => this.post<Workflow>(`${API_BASE}/workflows`, w);
  update = (id: string, w: WorkflowInput) => this.put<Workflow>(`${API_BASE}/workflows/${enc(id)}`, w);
  remove = (id: string) => this.del<{ ok: true }>(`${API_BASE}/workflows/${enc(id)}`);
  fromTemplate = (template_id: string) => this.post<Workflow>(`${API_BASE}/workflows/from-template`, { template_id });
  samples = (trigger: AlertTrigger, size = 20) => this.post<AlertSample[]>(`${API_BASE}/samples`, { trigger, size });
  test = (id: string | undefined, workflow: WorkflowInput, ref: AlertRef) => this.post<Run>(`${API_BASE}/workflows/${enc(id ?? 'draft')}/test`, { workflow, ...ref });
  runNow = (id: string, ref: AlertRef) => this.post<Run>(`${API_BASE}/workflows/${enc(id)}/run`, ref);

  runs = (query: Query = {}) => this.get<Paged<Run>>(`${API_BASE}/runs`, query);
  run = (id: string) => this.get<Run>(`${API_BASE}/runs/${enc(id)}`);
  approve = (id: string, comment = '') => this.post<Run>(`${API_BASE}/runs/${enc(id)}/approve`, { comment });
  reject = (id: string, comment = '') => this.post<Run>(`${API_BASE}/runs/${enc(id)}/reject`, { comment });
  cancel = (id: string) => this.post<Run>(`${API_BASE}/runs/${enc(id)}/cancel`);
  approvals = () => this.get<Run[]>(`${API_BASE}/approvals`);

  settings = () => this.get<SettingsView>(`${API_BASE}/settings`);
  saveSettings = (s: Partial<WorkflowSettings>) => this.put<WorkflowSettings>(`${API_BASE}/settings`, s);
}
