export const PLUGIN_ID = 'socblitzForensics';
export const PLUGIN_NAME = 'Forensics';
export const APP_ID = 'socblitz-forensics';
export const API_BASE = '/api/socblitz_forensics';

export const NAV_CATEGORY = {
  id: 'socblitz_forensics',
  label: 'SocBlitz Forensics',
  euiIconType: 'inspect',
  order: 1100,
};

/** A Digital Forensics client as the UI sees it (already flattened by the server). */
export interface VrClient {
  client_id: string;
  hostname: string;
  fqdn: string;
  os: string; // windows | linux | darwin
  release: string;
  last_seen_at: number; // epoch µs as Digital Forensics reports it
  first_seen_at: number;
  last_ip: string;
  labels: string[];
  agent_version: string;
  online: boolean;
}

/** A Wazuh agent as read from wazuh-monitoring-*. */
export interface WazuhAgent {
  id: string;
  name: string;
  ip: string;
  status: string;
  os_name: string;
  os_platform: string;
  version: string;
  last_keepalive: string;
  group: string[];
}

/** One row of the Endpoints page: a Wazuh agent, a Digital Forensics client, or both. */
export interface Endpoint {
  key: string;
  hostname: string;
  wazuh?: WazuhAgent;
  velociraptor?: VrClient;
  match: 'hostname' | 'fqdn' | 'ip' | 'none';
}

export interface VrFlow {
  session_id: string;
  client_id: string;
  state: string; // RUNNING (anything not yet finished) | FINISHED | ERROR
  artifacts: string[];
  create_time: number;
  start_time: number;
  active_time: number;
  creator: string;
  total_uploaded_files: number;
  total_collected_rows: number;
  status: string;
}

export interface VrArtifact {
  name: string;
  description: string;
  type: string;
  author: string;
  parameters: Array<{ name: string; description?: string; default?: string; type?: string }>;
  sources_count: number;
  built_in: boolean;
}

export interface VrHunt {
  hunt_id: string;
  hunt_description: string;
  state: string;
  artifacts: string[];
  create_time: number;
  start_time: number;
  expires: number;
  creator: string;
  total_clients_scheduled: number;
  total_clients_with_results: number;
  total_clients_with_errors: number;
}

export interface QueryResult {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  total: number;
  log?: string;
}

export interface ForensicsStatus {
  configured: boolean;
  connected: boolean;
  api_config_path: string;
  server_version?: string;
  server_name?: string;
  api_endpoint?: string;
  error?: string;
  clients_total?: number;
  clients_online?: number;
  flows_running?: number;
  hunts_running?: number;
}
