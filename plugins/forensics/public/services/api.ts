import type { HttpSetup } from '../../../../src/core/public';
import {
  API_BASE,
  ForensicsStatus,
  Endpoint,
  VrClient,
  VrFlow,
  VrArtifact,
  VrHunt,
  QueryResult,
  WazuhAgent,
} from '../../common';

export interface EndpointsResponse {
  endpoints: Endpoint[];
  summary: {
    wazuh_agents: number;
    velociraptor_clients: number;
    both: number;
    wazuh_only: number;
    velociraptor_only: number;
  };
}

export interface CollectRequest {
  artifacts: string[];
  parameters: Record<string, string>;
  timeout?: number;
  maxRows?: number;
  urgent?: boolean;
}

export interface HuntRequest {
  description: string;
  artifacts: string[];
  parameters: Record<string, string>;
  includeLabels?: string[];
  excludeLabels?: string[];
  os?: 'windows' | 'linux' | 'darwin';
  expiresHours?: number;
  pause?: boolean;
}

/** Thin typed wrapper over the plugin's own REST API. Errors surface as Error(message). */
export class ForensicsApi {
  constructor(private readonly http: HttpSetup) {}

  private async call<T>(method: 'get' | 'post', path: string, opts: { query?: any; body?: any } = {}): Promise<T> {
    try {
      return await this.http[method]<T>(`${API_BASE}${path}`, {
        query: opts.query,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      });
    } catch (e: any) {
      const msg = e?.body?.message ?? e?.message ?? String(e);
      throw new Error(msg);
    }
  }

  status = () => this.call<ForensicsStatus>('get', '/status');
  endpoints = () => this.call<EndpointsResponse>('get', '/endpoints');
  clients = (search = '') => this.call<VrClient[]>('get', '/clients', { query: { search } });
  client = (clientId: string) => this.call<VrClient>('get', `/clients/${enc(clientId)}`);
  setLabels = (clientId: string, labels: string[], op: 'set' | 'remove') =>
    this.call<VrClient>('post', `/clients/${enc(clientId)}/labels`, { body: { labels, op } });
  quarantine = (clientId: string, enable: boolean, message?: string) =>
    this.call<{ flow_id: string }>('post', `/clients/${enc(clientId)}/quarantine`, { body: { enable, message } });

  flows = (clientId: string) => this.call<VrFlow[]>('get', `/clients/${enc(clientId)}/flows`);
  flow = (clientId: string, flowId: string) =>
    this.call<VrFlow & { raw: any }>('get', `/clients/${enc(clientId)}/flows/${enc(flowId)}`);
  collect = (clientId: string, req: CollectRequest) =>
    this.call<{ flow_id: string }>('post', `/clients/${enc(clientId)}/flows`, { body: req });
  cancelFlow = (clientId: string, flowId: string) =>
    this.call<{ ok: boolean }>('post', `/clients/${enc(clientId)}/flows/${enc(flowId)}/cancel`);
  flowResults = (clientId: string, flowId: string, artifact = '', limit = 1000) =>
    this.call<QueryResult & { artifact?: string }>('get', `/clients/${enc(clientId)}/flows/${enc(flowId)}/results`, {
      query: { artifact, limit },
    });
  flowLogs = (clientId: string, flowId: string) =>
    this.call<QueryResult>('get', `/clients/${enc(clientId)}/flows/${enc(flowId)}/logs`);
  flowUploads = (clientId: string, flowId: string) =>
    this.call<QueryResult>('get', `/clients/${enc(clientId)}/flows/${enc(flowId)}/uploads`);

  artifacts = (search = '') => this.call<VrArtifact[]>('get', '/artifacts', { query: { search } });
  artifact = (name: string) => this.call<Record<string, any>>('get', `/artifacts/${enc(name)}`);

  hunts = () => this.call<VrHunt[]>('get', '/hunts');
  createHunt = (req: HuntRequest) => this.call<{ hunt_id: string }>('post', '/hunts', { body: req });
  updateHunt = (huntId: string, action: 'stop' | 'start') =>
    this.call<{ ok: boolean }>('post', `/hunts/${enc(huntId)}/${action}`);
  huntResults = (huntId: string, artifact = '', limit = 1000) =>
    this.call<QueryResult & { artifact?: string }>('get', `/hunts/${enc(huntId)}/results`, { query: { artifact, limit } });
  huntFlows = (huntId: string) => this.call<QueryResult>('get', `/hunts/${enc(huntId)}/flows`);

  vql = (vql: string, env: Record<string, string> = {}, maxRows = 1000) =>
    this.call<QueryResult>('post', '/vql', { body: { vql, env, maxRows } });
}

const enc = encodeURIComponent;
export type { WazuhAgent };
