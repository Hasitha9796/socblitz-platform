export const PLUGIN_ID = 'socblitzAgents';
export const PLUGIN_NAME = 'SocBlitz Agents';
export const APP_ID = 'socblitz-agents';
export const API_BASE = '/api/socblitz_agents';

/** Its own top-level nav category: the stock "Agents management" one is
 *  hidden by the branding script and replaced by this. */
export const NAV_CATEGORY = {
  id: 'socblitz_agents',
  label: 'SocBlitz Agents',
  euiIconType: 'usersRolesApp',
  order: 650,
};

/** An enrolled agent, as the Wazuh API reports it. */
export interface Agent {
  id: string;
  name: string;
  ip: string;
  status: string;            // active | disconnected | never_connected | pending
  os?: { name?: string; version?: string; platform?: string; uname?: string };
  version?: string;
  group?: string[];
  lastKeepAlive?: string;
  dateAdd?: string;
  node_name?: string;
  manager?: string;
  registerIP?: string;
  group_config_status?: string;
}

export interface Group {
  name: string;
  count: number;
  mergedSum?: string;
  configSum?: string;
}

/** One installable artefact produced by agent/build-socblitz-agents.sh. */
export interface AgentPackage {
  file: string;
  size: number;
  family: string;            // deb | rpm | windows | macos | solaris | aix | hpux
  arch: string;
  forensics: boolean;
  url?: string;
}

export interface PackagesResponse {
  version: string;
  packages: AgentPackage[];
  source: string;
  downloadBase?: string;
  error?: string;
}

// ---------------------------------------------------------------------------
// Endpoint management (remote shell / files / processes / services), scripts,
// jobs and monitoring. Everything below travels over Digital Forensics through the
// socblitzForensics plugin (an optional dependency); Wazuh syscollector inventory
// is read by the browser through the wazuh proxy and needs no types here.
// ---------------------------------------------------------------------------

/** Artifacts the plugin registers on the Digital Forensics server (server/artifacts/*.yaml). */
export const ARTIFACT = {
  exec: 'SocBlitz.Remote.Exec',
  ls: 'SocBlitz.Remote.Ls',
  fetch: 'SocBlitz.Remote.Fetch',
  put: 'SocBlitz.Remote.Put',
  pslist: 'SocBlitz.Remote.Pslist',
  kill: 'SocBlitz.Remote.Kill',
  services: 'SocBlitz.Remote.Services',
  serviceControl: 'SocBlitz.Remote.ServiceControl',
  monitor: 'SocBlitz.Monitor.Stats',
} as const;

export type Shell = 'auto' | 'powershell' | 'cmd' | 'bash' | 'sh' | 'zsh' | 'python';
export const SHELLS: Shell[] = ['auto', 'powershell', 'cmd', 'bash', 'sh', 'zsh', 'python'];
export type TargetOs = 'any' | 'windows' | 'linux' | 'darwin';

/** Ceilings enforced server-side. */
export const LIMITS = {
  execTimeoutMax: 3600,
  execTimeoutDefault: 300,
  downloadMaxBytes: 48 * 1024 * 1024, // gRPC message ceiling is 64 MB; base64 adds a third
  uploadMaxBytes: 8 * 1024 * 1024,
  scriptMaxBytes: 512 * 1024,
};

export interface RemoteStatus {
  /** false when socblitzForensics is not installed or has no API config. */
  available: boolean;
  reason?: string;
  connected: boolean;
  server_version?: string;
  artifacts_installed: boolean;
  artifacts_error?: string;
  manager_api: boolean; // server-side Wazuh API client usable (scheduler, alerts)
  manager_api_error?: string;
  scheduler: boolean;
}

/** A Digital Forensics client, as far as this app needs to know. */
export interface RemoteClient {
  client_id: string;
  hostname: string;
  fqdn: string;
  os: string; // windows | linux | darwin
  release: string;
  online: boolean;
  last_seen_at: number; // epoch µs
  last_ip: string;
  agent_version: string;
}

/** A Wazuh agent joined with its Digital Forensics client (hostname → fqdn → ip). */
export interface RemoteEndpoint {
  agent_id?: string;
  hostname: string;
  client?: RemoteClient;
  match: 'hostname' | 'fqdn' | 'ip' | 'none';
}

export interface ExecRequest {
  shell: Shell;
  script: string;
  timeout_seconds?: number;
}

export interface ExecResult {
  flow_id: string;
  state: 'RUNNING' | 'FINISHED' | 'ERROR' | 'UNKNOWN';
  shell?: string;
  stdout: string;
  stderr: string;
  return_code?: number;
  started_at?: number; // epoch ms
  finished_at?: number;
  log?: string;
}

export interface FileEntry {
  path: string;
  name: string;
  size: number;
  mode: string;
  is_dir: boolean;
  is_link: boolean;
  mtime?: string;
  atime?: string;
  ctime?: string;
}

export interface ProcessEntry {
  pid: number;
  ppid: number;
  name: string;
  username: string;
  exe: string;
  command_line: string;
  memory: number;
  cpu_seconds: number;
  create_time?: string;
  threads?: number;
}

export interface ServiceEntry {
  name: string;
  display_name: string;
  state: string; // running | stopped | ...
  start_mode: string;
  pid: number;
  path: string;
  user: string;
  description: string;
}

export interface DiskSample {
  mount: string;
  total: number;
  used: number;
  used_percent: number;
}

export interface StatsSample {
  timestamp: number; // epoch seconds
  cpu_percent: number;
  mem_total: number;
  mem_used: number;
  mem_used_percent: number;
  disks: DiskSample[];
  uptime: number; // seconds
}

export interface FleetStatsRow {
  client: RemoteClient;
  agent_id?: string;
  hostname: string;
  sample?: StatsSample;
  stale: boolean; // no sample within 3 × frequency
}

export interface MonitorSettings {
  enabled: boolean;
  frequency_seconds: number;
  cpu_percent: number;
  mem_percent: number;
  disk_percent: number;
  /** Consecutive samples over a threshold before it counts (CPU spikes are noisy). */
  sustained_samples: number;
  /** Forward breaches and recoveries to the Wazuh manager as events (rules 100900+). */
  alert_to_wazuh: boolean;
  updated_at?: string;
  updated_by?: string;
}

export const DEFAULT_MONITOR_SETTINGS: MonitorSettings = {
  enabled: false,
  frequency_seconds: 60,
  cpu_percent: 90,
  mem_percent: 90,
  disk_percent: 90,
  sustained_samples: 3,
  alert_to_wazuh: true,
};

export type MonitorMetric = 'cpu' | 'memory' | 'disk';

export interface MonitorEvent {
  id: string;
  timestamp: string;
  client_id: string;
  hostname: string;
  agent_id?: string;
  metric: MonitorMetric;
  mount?: string;
  value: number;
  threshold: number;
  state: 'breach' | 'recovered';
  forwarded: boolean;
  forward_error?: string;
}

export interface Script {
  id: string;
  name: string;
  description: string;
  shell: Shell;
  os: TargetOs;
  content: string;
  timeout_seconds: number;
  created_at: string;
  updated_at: string;
  created_by: string;
  updated_by: string;
}

export interface JobTargets {
  mode: 'agents' | 'groups' | 'all';
  agents: string[]; // Wazuh agent ids
  groups: string[]; // Wazuh group names
}

export interface JobSchedule {
  type: 'manual' | 'once' | 'interval' | 'cron';
  /** ISO time for `once`. */
  at?: string;
  /** Minutes for `interval`. */
  every_minutes?: number;
  /** 5-field cron for `cron`, evaluated in the dashboard server's local time. */
  cron?: string;
}

export interface Job {
  id: string;
  name: string;
  description: string;
  script_id: string;
  script_name?: string;
  targets: JobTargets;
  schedule: JobSchedule;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  created_by: string;
  last_run_at?: string;
  last_run_status?: RunStatus;
  next_run_at?: string;
}

export type RunStatus = 'running' | 'success' | 'partial' | 'failed' | 'cancelled';
export type TargetState = 'pending' | 'running' | 'success' | 'failed' | 'skipped';

export interface RunTarget {
  agent_id: string;
  hostname: string;
  os: string;
  client_id?: string;
  flow_id?: string;
  state: TargetState;
  return_code?: number;
  stdout?: string;
  stderr?: string;
  error?: string;
  started_at?: string;
  finished_at?: string;
}

export interface JobRun {
  id: string;
  job_id: string; // '' for an ad-hoc "run script now"
  job_name: string;
  script_id: string;
  script_name: string;
  shell: Shell;
  trigger: 'manual' | 'schedule';
  started_by: string;
  started_at: string;
  finished_at?: string;
  status: RunStatus;
  targets_total: number;
  targets_done: number;
  targets_failed: number;
  targets: RunTarget[];
}
