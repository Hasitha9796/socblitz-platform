import type { HttpSetup } from '../../../../src/core/public';
import {
  API_BASE, RemoteStatus, RemoteEndpoint, RemoteClient, ExecRequest, ExecResult, FileEntry, ProcessEntry, ServiceEntry,
  StatsSample, FleetStatsRow, MonitorSettings, MonitorEvent, Script, Job, JobRun, JobTargets,
} from '../../common';

const R = `${API_BASE}/remote`;
type Query = Record<string, string | number | undefined>;
// core's http client percent-encodes the whole path (a "?" becomes "%3F"),
// so query parameters must travel in its `query` option, never in the path.
const q = (o: Query) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== ''));
const qs = (o: Query) =>
  Object.entries(q(o)).map(([k, v]) => `${k}=${encodeURIComponent(String(v))}`).join('&');

/** Typed client for this plugin's own server routes (everything Digital Forensics-backed, plus scripts/jobs/monitoring). */
export class RemoteApi {
  constructor(private readonly http: HttpSetup) {}

  private err(e: any): never {
    throw new Error(e?.body?.message ?? e?.message ?? String(e));
  }
  private get<T>(path: string, query?: Query) { return this.http.get<T>(path, query ? { query: q(query) } : undefined).catch((e) => this.err(e)); }
  private post<T>(path: string, body?: any) { return this.http.post<T>(path, body === undefined ? undefined : { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private putJson<T>(path: string, body: any) { return this.http.put<T>(path, { body: JSON.stringify(body) }).catch((e) => this.err(e)); }
  private del<T>(path: string) { return this.http.delete<T>(path).catch((e) => this.err(e)); }

  status = () => this.get<RemoteStatus>(`${R}/status`);
  endpoints = () => this.get<RemoteEndpoint[]>(`${R}/endpoints`);
  client = (id: string) => this.get<RemoteClient>(`${R}/clients/${enc(id)}`);

  exec = (id: string, req: ExecRequest) => this.post<{ flow_id: string }>(`${R}/clients/${enc(id)}/exec`, req);
  execStatus = (id: string, flow: string) => this.get<ExecResult>(`${R}/clients/${enc(id)}/exec/${enc(flow)}`);
  execCancel = (id: string, flow: string) => this.post(`${R}/clients/${enc(id)}/exec/${enc(flow)}/cancel`);

  ls = (id: string, path: string) => this.get<FileEntry[]>(`${R}/clients/${enc(id)}/ls`, { path });
  /** Browser-navigable URL; the route streams the file with a Content-Disposition. */
  fetchUrl = (id: string, path: string) => this.http.basePath.prepend(`${R}/clients/${enc(id)}/fetch?${qs({ path })}`);
  put = (id: string, path: string, content_base64: string) => this.post<{ path: string; size: number }>(`${R}/clients/${enc(id)}/put`, { path, content_base64 });

  processes = (id: string) => this.get<ProcessEntry[]>(`${R}/clients/${enc(id)}/processes`);
  kill = (id: string, pid: number) => this.post<{ pid: number; name: string; result: string }>(`${R}/clients/${enc(id)}/processes/${pid}/kill`);
  services = (id: string) => this.get<ServiceEntry[]>(`${R}/clients/${enc(id)}/services`);
  serviceControl = (id: string, name: string, action: 'start' | 'stop' | 'restart') =>
    this.post<{ stdout: string; stderr: string; return_code: number }>(`${R}/clients/${enc(id)}/services/${enc(name)}/${action}`);
  stats = (id: string, hours: number) => this.get<StatsSample[]>(`${R}/clients/${enc(id)}/stats`, { hours });

  monitorSettings = () => this.get<MonitorSettings>(`${API_BASE}/monitor/settings`);
  saveMonitorSettings = (s: MonitorSettings) => this.putJson<MonitorSettings>(`${API_BASE}/monitor/settings`, stripMeta(s));
  monitorFleet = () => this.get<FleetStatsRow[]>(`${API_BASE}/monitor/fleet`);
  monitorEvents = (limit = 200, client_id?: string) => this.get<MonitorEvent[]>(`${API_BASE}/monitor/events`, { limit, client_id });

  scripts = () => this.get<Script[]>(`${API_BASE}/scripts`);
  saveScript = (s: Partial<Script>) =>
    s.id ? this.putJson<Script>(`${API_BASE}/scripts/${enc(s.id)}`, scriptBody(s)) : this.post<Script>(`${API_BASE}/scripts`, scriptBody(s));
  deleteScript = (id: string) => this.del(`${API_BASE}/scripts/${enc(id)}`);
  runScript = (id: string, targets: JobTargets) => this.post<JobRun>(`${API_BASE}/scripts/${enc(id)}/run`, { targets });

  jobs = () => this.get<Job[]>(`${API_BASE}/jobs`);
  saveJob = (j: Partial<Job>) => (j.id ? this.putJson<Job>(`${API_BASE}/jobs/${enc(j.id)}`, jobBody(j)) : this.post<Job>(`${API_BASE}/jobs`, jobBody(j)));
  deleteJob = (id: string) => this.del(`${API_BASE}/jobs/${enc(id)}`);
  runJob = (id: string) => this.post<JobRun>(`${API_BASE}/jobs/${enc(id)}/run`);
  runs = (job_id?: string, limit = 100) => this.get<JobRun[]>(`${API_BASE}/runs`, { job_id, limit });
  run = (id: string) => this.get<JobRun>(`${API_BASE}/runs/${enc(id)}`);
  cancelRun = (id: string) => this.post<{ cancelling: boolean }>(`${API_BASE}/runs/${enc(id)}/cancel`);
}

const enc = encodeURIComponent;
const scriptBody = (s: Partial<Script>) => ({
  name: s.name, description: s.description ?? '', shell: s.shell, os: s.os, content: s.content ?? '', timeout_seconds: s.timeout_seconds ?? 300,
});
const jobBody = (j: Partial<Job>) => ({
  name: j.name, description: j.description ?? '', script_id: j.script_id, targets: j.targets, schedule: j.schedule, enabled: j.enabled ?? true,
});
const stripMeta = (s: MonitorSettings) => ({
  enabled: s.enabled, frequency_seconds: s.frequency_seconds, cpu_percent: s.cpu_percent, mem_percent: s.mem_percent,
  disk_percent: s.disk_percent, sustained_samples: s.sustained_samples, alert_to_wazuh: s.alert_to_wazuh,
});
