import type { OpenSearchClient } from '../../../src/core/server';

// eslint-disable-next-line @typescript-eslint/no-empty-interface
export interface SocBlitzWorkflowPluginSetup {}
/**
 * What other SocBlitz plugins (the AI Analyst) may call: start containment steps
 * as an ad-hoc run through the normal executor, and read a run back.
 * Declared structurally on the caller's side too (plugins/analyst
 * server/services/response.ts) — keep the shapes in sync.
 */
export interface SocBlitzWorkflowPluginStart {
  respond(input: {
    source: string;
    name: string;
    steps: Array<{ id: string; type: string; name?: string; params: Record<string, any> }>;
    alert: Record<string, any>;
    containment: 'simulate' | 'live';
    startedBy: string;
    manualMinutes?: number;
  }): Promise<{ id: string; status: string }>;
  getRun(id: string): Promise<any | undefined>;
}

export interface QueryResult {
  columns: string[];
  rows: Array<Record<string, any>>;
  total: number;
  log?: string;
}

export interface VrClientInfo {
  client_id: string;
  hostname: string;
  fqdn: string;
  os: string;
  release: string;
  last_seen_at: number;
  first_seen_at: number;
  last_ip: string;
  labels: string[];
  agent_version: string;
  online: boolean;
}

export interface VrFlowInfo {
  session_id: string;
  client_id: string;
  state: string;
  artifacts: string[];
  create_time: number;
  start_time: number;
  active_time: number;
  status?: string;
  raw?: any;
}

export interface WazuhMonitoringAgent {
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

/**
 * The slice of socblitzForensics' server setup contract this plugin uses. It is
 * declared structurally here (rather than imported) because each plugin is
 * built on its own in the Docker builder; the shapes must match
 * plugins/forensics/server/types.ts.
 */
export interface ForensicsContract {
  velociraptor: {
    isConfigured(): boolean;
    endpoint(): string | undefined;
    query(vql: string, opts?: { env?: Record<string, string>; maxRows?: number; timeoutSeconds?: number }): Promise<QueryResult>;
  };
  vql: {
    serverInfo(): Promise<{ version?: string; hostname?: string }>;
    searchClients(search?: string, limit?: number): Promise<VrClientInfo[]>;
    getClient(clientId: string): Promise<VrClientInfo | undefined>;
    collect(
      clientId: string,
      artifacts: string[],
      parameters: Record<string, string>,
      opts?: { timeout?: number; maxRows?: number; urgent?: boolean }
    ): Promise<{ flow_id: string; raw: any }>;
    getFlow(clientId: string, flowId: string): Promise<(VrFlowInfo & { raw: any }) | undefined>;
    cancelFlow(clientId: string, flowId: string): Promise<void>;
    flowResults(clientId: string, flowId: string, artifact: string, limit?: number): Promise<QueryResult>;
    flowLogs(clientId: string, flowId: string, limit?: number): Promise<QueryResult>;
    flowUploads(clientId: string, flowId: string, limit?: number): Promise<QueryResult>;
  };
  wazuh: {
    listAgents(client: OpenSearchClient): Promise<WazuhMonitoringAgent[]>;
    correlate(
      agents: WazuhMonitoringAgent[],
      clients: VrClientInfo[]
    ): Array<{ key: string; hostname: string; wazuh?: WazuhMonitoringAgent; velociraptor?: VrClientInfo; match: 'hostname' | 'fqdn' | 'ip' | 'none' }>;
  };
}

