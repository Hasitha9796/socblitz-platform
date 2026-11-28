import type { HttpSetup } from '../../../../src/core/public';
import {
  AgentOption, API_BASE, CveDetail, CveSummary, EngineStatus, HostDetail, JobTargets, Overview, PatchHost, PatchJob, PatchRun, PatchSelection, PatchSettings, PatchUpdate,
  RebootPolicy, FindingException, ExceptionType, Reports, IntelStatus,
} from '../../common';

type Query = Record<string, string | number | boolean | undefined>;
const q = (o: Query) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));
const enc = encodeURIComponent;

export interface Paged<T> { items: T[]; total: number }
export interface UpdatesPage extends Paged<PatchUpdate> { packages: Array<{ name: string; title?: string; hosts: number; security: boolean; cves: number }> }
export type JobInput = Omit<PatchJob, 'id' | 'created_at' | 'updated_at' | 'created_by' | 'last_run_at' | 'last_run_status' | 'next_run_at' | 'rollout_state'>;
export interface CveDetailFull extends CveDetail { intel?: { kev?: boolean; kev_name?: string; kev_vendor?: string; kev_product?: string; kev_added?: string; kev_due?: string; kev_action?: string; kev_ransomware?: boolean; epss?: number; epss_pct?: number; epss_date?: string }; exceptions: FindingException[] }
export interface ExceptionInput { cves: string[]; agent_id?: string; package?: string; type: ExceptionType; reason: string; expires_at?: string }

export class PatchApi {
  constructor(private readonly http: HttpSetup) {}
  private err(e: any): never { throw new Error(e?.body?.message ?? e?.message ?? String(e)); }
  private get<T>(path: string, query?: Query) { return this.http.get<T>(path, query ? { query: q(query) } : undefined).catch((e) => this.err(e)); }
  private post<T>(path: string, body?: any) { return this.http.post<T>(path, body === undefined ? undefined : { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private put<T>(path: string, body: any) { return this.http.put<T>(path, { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private del<T>(path: string) { return this.http.delete<T>(path).catch((e) => this.err(e)); }

  status = () => this.get<EngineStatus>(`${API_BASE}/status`);
  overview = () => this.get<Overview>(`${API_BASE}/overview`);
  sync = () => this.post<EngineStatus>(`${API_BASE}/sync`);
  agents = () => this.get<{ agents: AgentOption[]; groups: Array<{ name: string; count: number }> }>(`${API_BASE}/agents`);

  hosts = () => this.get<PatchHost[]>(`${API_BASE}/hosts`);
  host = (id: string) => this.get<HostDetail>(`${API_BASE}/hosts/${enc(id)}`);
  scanHost = (id: string, refresh = true) => this.post<PatchRun>(`${API_BASE}/hosts/${enc(id)}/scan`, { refresh });
  patchHost = (id: string, selection: PatchSelection, reboot?: RebootPolicy) => this.post<PatchRun>(`${API_BASE}/hosts/${enc(id)}/patch`, { selection, reboot });
  rebootHost = (id: string) => this.post<PatchRun>(`${API_BASE}/hosts/${enc(id)}/reboot`);

  cves = (query: Query) => this.get<Paged<CveSummary>>(`${API_BASE}/cves`, query);
  cve = (id: string) => this.get<CveDetailFull>(`${API_BASE}/cves/${enc(id)}`);
  exportUrl = () => this.http.basePath.prepend(`${API_BASE}/export/cves.csv`);

  hostContext = (id: string, c: { criticality_override: number | null; internet_facing: boolean; owner: string }) => this.put<PatchHost>(`${API_BASE}/hosts/${enc(id)}/context`, c);
  exceptions = (query: Query = {}) => this.get<FindingException[]>(`${API_BASE}/exceptions`, query);
  addException = (e: ExceptionInput) => this.post<FindingException[]>(`${API_BASE}/exceptions`, e);
  removeException = (id: string) => this.del<{ ok: true }>(`${API_BASE}/exceptions/${enc(id)}`);
  reports = (days = 90) => this.get<Reports>(`${API_BASE}/reports`, { days });
  refreshIntel = () => this.post<IntelStatus>(`${API_BASE}/intel/refresh`);
  rolloutAction = (jobId: string, action: 'abort' | 'promote') => this.post<PatchJob>(`${API_BASE}/jobs/${enc(jobId)}/rollout/${action}`);

  updates = (query: Query) => this.get<UpdatesPage>(`${API_BASE}/updates`, query);
  exclude = (id: string, excluded: boolean, note = '') => this.put<PatchUpdate>(`${API_BASE}/updates/${enc(id)}/exclude`, { excluded, note });

  patch = (targets: JobTargets, selection: PatchSelection, reboot?: RebootPolicy) => this.post<PatchRun>(`${API_BASE}/patch`, { targets, selection, reboot });
  scan = (targets?: JobTargets, refresh = true) => this.post<PatchRun>(`${API_BASE}/scan`, { targets, refresh });
  reboot = (targets: JobTargets) => this.post<PatchRun>(`${API_BASE}/reboot`, { targets });

  jobs = () => this.get<PatchJob[]>(`${API_BASE}/jobs`);
  createJob = (j: JobInput) => this.post<PatchJob>(`${API_BASE}/jobs`, j);
  updateJob = (id: string, j: JobInput) => this.put<PatchJob>(`${API_BASE}/jobs/${enc(id)}`, j);
  deleteJob = (id: string) => this.del<{ ok: true }>(`${API_BASE}/jobs/${enc(id)}`);
  runJob = (id: string) => this.post<PatchRun>(`${API_BASE}/jobs/${enc(id)}/run`);

  runs = (query: Query = {}) => this.get<PatchRun[]>(`${API_BASE}/runs`, query);
  run = (id: string) => this.get<PatchRun>(`${API_BASE}/runs/${enc(id)}`);
  cancelRun = (id: string) => this.post<{ ok: boolean }>(`${API_BASE}/runs/${enc(id)}/cancel`);

  settings = () => this.get<PatchSettings>(`${API_BASE}/settings`);
  saveSettings = (s: PatchSettings) => { const { id, updated_at, updated_by, ...body } = s; return this.put<PatchSettings>(`${API_BASE}/settings`, body); };
}
