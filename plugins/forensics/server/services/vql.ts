/*
 * Everything the plugin asks Digital Forensics for, as VQL.
 *
 * User input never gets spliced into a query string: it travels in the
 * query's `env` (string key/values) and is read back inside VQL by name, with
 * lists/dicts passed as JSON and decoded server-side via parse_json_array()
 * / parse_json(). That keeps quoting/injection off the table entirely.
 *
 * Env names carry a SocBlitz prefix because VQL already has names like
 * `Artifact` in scope (it's how artifacts are invoked) — a bare `Artifact`
 * env variable is shadowed and source(artifact=...) fails with "not known".
 */
import type { VelociraptorClient } from '../velociraptor/client';
import type { VrClient, VrFlow, VrArtifact, VrHunt, QueryResult } from '../../common';

const num = (v: unknown): number => (typeof v === 'number' ? v : Number(v) || 0);
// Digital Forensics mixes units: most timestamps are epoch microseconds, but e.g.
// clients().first_seen_at is seconds. Normalise everything to microseconds
// by magnitude so the UI can treat them uniformly.
const micros = (v: unknown): number => {
  const n = num(v);
  if (n <= 0) return 0;
  if (n > 1e14) return n; // already µs
  if (n > 1e11) return n * 1e3; // ms
  return n * 1e6; // s
};
const str = (v: unknown): string => (v === undefined || v === null ? '' : String(v));
const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
// Built-in artifact descriptions and flow log lines name the upstream engine;
// the dashboard only ever calls it Digital Forensics. Prose only — VQL, paths
// and result rows are passed through untouched.
const brand = (v: unknown): string => str(v).replace(/\bVelociraptor\b/g, 'Digital Forensics');

/**
 * The API reports a flow as WAITING (queued, client not yet reached), then
 * IN_PROGRESS while the client works, then FINISHED / ERROR. Callers only
 * care about "still going" vs "done", so every not-yet-finished state is
 * folded into RUNNING — the one name the UI and socblitzAgents already test for.
 */
export const normaliseFlowState = (raw: unknown): string => {
  const s = str(raw).toUpperCase();
  if (!s || s === 'UNSET' || s === 'WAITING' || s === 'IN_PROGRESS' || s === 'RUNNING') return 'RUNNING';
  return s;
};

export class VqlService {
  constructor(
    private readonly vr: VelociraptorClient,
    private readonly onlineThresholdSeconds: number
  ) {}

  // ---- server ---------------------------------------------------------

  async serverInfo(): Promise<{ version?: string; hostname?: string }> {
    const out: { version?: string; hostname?: string } = {};
    try {
      const r = await this.vr.query('SELECT config.version.version AS version FROM scope()', { maxRows: 1 });
      out.version = str(r.rows[0]?.version) || undefined;
    } catch {
      /* non-fatal */
    }
    try {
      const r = await this.vr.query('SELECT Hostname FROM info()', { maxRows: 1 });
      out.hostname = str(r.rows[0]?.Hostname) || undefined;
    } catch {
      /* non-fatal */
    }
    return out;
  }

  // ---- clients --------------------------------------------------------

  private toClient(row: Record<string, any>): VrClient {
    const os = row.os_info ?? {};
    const lastSeen = micros(row.last_seen_at);
    const ageSeconds = Date.now() / 1000 - lastSeen / 1e6;
    return {
      client_id: str(row.client_id),
      hostname: str(os.hostname),
      fqdn: str(os.fqdn),
      os: str(os.system),
      release: str(os.release),
      last_seen_at: lastSeen,
      first_seen_at: micros(row.first_seen_at),
      last_ip: str(row.last_ip),
      labels: arr(row.labels),
      agent_version: str(row.agent_information?.version),
      online: lastSeen > 0 && ageSeconds < this.onlineThresholdSeconds,
    };
  }

  async searchClients(search = '', limit = 5000): Promise<VrClient[]> {
    const n = Math.max(1, Math.min(limit, 20000));
    // clients() with no search lists the whole fleet; with one it uses
    // Digital Forensics's own search index (host:, label:, ip:, client id...).
    const r = await this.vr.query(
      search
        ? `SELECT client_id, os_info, last_seen_at, first_seen_at, last_ip, labels, agent_information
           FROM clients(search=SocBlitzSearch) LIMIT ${n}`
        : `SELECT client_id, os_info, last_seen_at, first_seen_at, last_ip, labels, agent_information
           FROM clients() LIMIT ${n}`,
      { env: { SocBlitzSearch: search }, maxRows: n }
    );
    return r.rows.map((row) => this.toClient(row));
  }

  async getClient(clientId: string): Promise<VrClient | undefined> {
    const r = await this.vr.query(
      `SELECT client_id, os_info, last_seen_at, first_seen_at, last_ip, labels, agent_information
       FROM clients(client_id=SocBlitzClientId) LIMIT 1`,
      { env: { SocBlitzClientId: clientId }, maxRows: 1 }
    );
    return r.rows[0] ? this.toClient(r.rows[0]) : undefined;
  }

  async setLabels(clientId: string, labels: string[], op: 'set' | 'remove'): Promise<void> {
    await this.vr.query(
      `SELECT label(client_id=SocBlitzClientId, labels=parse_json_array(data=SocBlitzLabelsJSON), op=SocBlitzOp) AS result FROM scope()`,
      { env: { SocBlitzClientId: clientId, SocBlitzLabelsJSON: JSON.stringify(labels), SocBlitzOp: op }, maxRows: 1 }
    );
  }

  // ---- flows ----------------------------------------------------------

  private toFlow(row: Record<string, any>): VrFlow {
    const req = row.request ?? {};
    return {
      session_id: str(row.session_id),
      client_id: str(row.client_id),
      state: normaliseFlowState(row.state),
      artifacts: arr(req.artifacts),
      create_time: micros(row.create_time),
      start_time: micros(row.start_time),
      active_time: micros(row.active_time),
      creator: str(req.creator),
      total_uploaded_files: num(row.total_uploaded_files),
      total_collected_rows: num(row.total_collected_rows),
      status: str(row.status),
    };
  }

  async listFlows(clientId: string, limit = 200): Promise<VrFlow[]> {
    const r = await this.vr.query(
      `SELECT * FROM flows(client_id=SocBlitzClientId) ORDER BY create_time DESC LIMIT ${limit}`,
      { env: { SocBlitzClientId: clientId }, maxRows: limit }
    );
    return r.rows.map((row) => this.toFlow(row));
  }

  async getFlow(clientId: string, flowId: string): Promise<(VrFlow & { raw: any }) | undefined> {
    const r = await this.vr.query(`SELECT * FROM flows(client_id=SocBlitzClientId, flow_id=SocBlitzFlowId) LIMIT 1`, {
      env: { SocBlitzClientId: clientId, SocBlitzFlowId: flowId },
      maxRows: 1,
    });
    return r.rows[0] ? { ...this.toFlow(r.rows[0]), raw: r.rows[0] } : undefined;
  }

  async collect(
    clientId: string,
    artifacts: string[],
    parameters: Record<string, string>,
    opts: { timeout?: number; maxRows?: number; urgent?: boolean } = {}
  ): Promise<{ flow_id: string; raw: any }> {
    // Numbers and booleans are validated by the route schema, so they can be
    // VQL literals; everything user-typed still goes through env.
    const timeout = Math.max(10, Math.floor(opts.timeout ?? 600));
    const maxRows = Math.max(1, Math.floor(opts.maxRows ?? 1000000));
    const r = await this.vr.query(
      `SELECT collect_client(
          client_id=SocBlitzClientId,
          artifacts=parse_json_array(data=SocBlitzArtifactsJSON),
          env=parse_json(data=SocBlitzParamsJSON),
          timeout=${timeout},
          max_rows=${maxRows},
          urgent=${opts.urgent ? 'true' : 'false'}) AS flow
       FROM scope()`,
      {
        env: {
          SocBlitzClientId: clientId,
          SocBlitzArtifactsJSON: JSON.stringify(artifacts),
          SocBlitzParamsJSON: JSON.stringify(parameters),
        },
        maxRows: 1,
      }
    );
    const flow = (r.rows[0]?.flow ?? {}) as any;
    const flowId = str(flow.flow_id ?? flow.session_id);
    if (!flowId) {
      throw new Error(`Digital Forensics did not return a flow id${r.log ? `: ${r.log}` : ''}`);
    }
    return { flow_id: flowId, raw: flow };
  }

  async cancelFlow(clientId: string, flowId: string): Promise<void> {
    await this.vr.query(`SELECT cancel_flow(client_id=SocBlitzClientId, flow_id=SocBlitzFlowId) AS r FROM scope()`, {
      env: { SocBlitzClientId: clientId, SocBlitzFlowId: flowId },
      maxRows: 1,
    });
  }

  async flowResults(clientId: string, flowId: string, artifact: string, limit = 1000): Promise<QueryResult> {
    return this.vr.query(
      `SELECT * FROM source(client_id=SocBlitzClientId, flow_id=SocBlitzFlowId, artifact=SocBlitzArtifact) LIMIT ${limit}`,
      { env: { SocBlitzClientId: clientId, SocBlitzFlowId: flowId, SocBlitzArtifact: artifact }, maxRows: limit }
    );
  }

  async flowLogs(clientId: string, flowId: string, limit = 500): Promise<QueryResult> {
    const r = await this.vr.query(`SELECT * FROM flow_logs(client_id=SocBlitzClientId, flow_id=SocBlitzFlowId) LIMIT ${limit}`, {
      env: { SocBlitzClientId: clientId, SocBlitzFlowId: flowId },
      maxRows: limit,
    });
    return { ...r, rows: r.rows.map((row: any) => (typeof row.message === 'string' ? { ...row, message: brand(row.message) } : row)) };
  }

  async flowUploads(clientId: string, flowId: string, limit = 500): Promise<QueryResult> {
    return this.vr.query(`SELECT * FROM uploads(client_id=SocBlitzClientId, flow_id=SocBlitzFlowId) LIMIT ${limit}`, {
      env: { SocBlitzClientId: clientId, SocBlitzFlowId: flowId },
      maxRows: limit,
    });
  }

  // ---- artifacts ------------------------------------------------------

  async listArtifacts(search = ''): Promise<VrArtifact[]> {
    const r = await this.vr.query(
      `SELECT name, description, type, author, parameters, sources, built_in
       FROM artifact_definitions()
       WHERE SocBlitzSearch = "" OR name =~ SocBlitzSearch OR description =~ SocBlitzSearch`,
      { env: { SocBlitzSearch: search }, maxRows: 10000 }
    );
    return r.rows.map((row: any) => ({
      name: str(row.name),
      description: brand(row.description),
      type: str(row.type) || 'client',
      author: str(row.author),
      parameters: Array.isArray(row.parameters)
        ? row.parameters.map((p: any) => ({
            name: str(p.name),
            description: brand(p.description),
            default: str(p.default),
            type: str(p.type),
          }))
        : [],
      sources_count: Array.isArray(row.sources) ? row.sources.length : 0,
      built_in: Boolean(row.built_in),
    }));
  }

  async getArtifact(name: string): Promise<Record<string, unknown> | undefined> {
    const r = await this.vr.query(`SELECT * FROM artifact_definitions(names=SocBlitzName) LIMIT 1`, {
      env: { SocBlitzName: name },
      maxRows: 1,
    });
    return r.rows[0];
  }

  // ---- hunts ----------------------------------------------------------

  private toHunt(row: Record<string, any>): VrHunt {
    const stats = row.stats ?? {};
    const req = row.start_request ?? {};
    return {
      hunt_id: str(row.hunt_id),
      hunt_description: str(row.hunt_description),
      state: str(row.state),
      artifacts: arr(req.artifacts ?? row.artifacts),
      create_time: micros(row.create_time),
      start_time: micros(row.start_time),
      expires: micros(row.expires),
      creator: str(row.creator),
      total_clients_scheduled: num(stats.total_clients_scheduled),
      total_clients_with_results: num(stats.total_clients_with_results),
      total_clients_with_errors: num(stats.total_clients_with_errors),
    };
  }

  async listHunts(limit = 200): Promise<VrHunt[]> {
    const r = await this.vr.query(`SELECT * FROM hunts() ORDER BY create_time DESC LIMIT ${limit}`, {
      maxRows: limit,
    });
    return r.rows.map((row) => this.toHunt(row));
  }

  async createHunt(input: {
    description: string;
    artifacts: string[];
    parameters: Record<string, string>;
    includeLabels?: string[];
    excludeLabels?: string[];
    os?: string;
    expiresHours?: number;
    pause?: boolean;
  }): Promise<{ hunt_id: string; raw: any }> {
    // hunt() takes parameters as spec = {artifact: {param: value}} (no env),
    // and a single os string — an empty os aborts the call, so it's only
    // passed when set. Checked against 0.77.
    const spec: Record<string, Record<string, string>> = {};
    for (const a of input.artifacts) spec[a] = input.parameters ?? {};
    const expires = Math.max(60, Math.round((input.expiresHours ?? 24 * 7) * 3600));
    const r = await this.vr.query(
      `SELECT hunt(
          description=SocBlitzDescription,
          artifacts=parse_json_array(data=SocBlitzArtifactsJSON),
          spec=parse_json(data=SocBlitzSpecJSON),
          include_labels=parse_json_array(data=SocBlitzIncludeJSON),
          exclude_labels=parse_json_array(data=SocBlitzExcludeJSON),
          ${input.os ? 'os=SocBlitzOs,' : ''}
          expires=now() + ${expires},
          pause=${input.pause ? 'true' : 'false'}) AS hunt
       FROM scope()`,
      {
        env: {
          SocBlitzDescription: input.description,
          SocBlitzArtifactsJSON: JSON.stringify(input.artifacts),
          SocBlitzSpecJSON: JSON.stringify(spec),
          SocBlitzIncludeJSON: JSON.stringify(input.includeLabels ?? []),
          SocBlitzExcludeJSON: JSON.stringify(input.excludeLabels ?? []),
          SocBlitzOs: input.os ?? '',
        },
        maxRows: 1,
      }
    );
    const hunt = (r.rows[0]?.hunt ?? {}) as any;
    const huntId = str(hunt.hunt_id ?? hunt.SocBlitzHuntId);
    if (!huntId) throw new Error(`Digital Forensics did not return a hunt id${r.log ? `: ${r.log}` : ''}`);
    return { hunt_id: huntId, raw: hunt };
  }

  async updateHunt(huntId: string, action: 'stop' | 'start'): Promise<void> {
    await this.vr.query(
      action === 'stop'
        ? `SELECT hunt_update(hunt_id=SocBlitzHuntId, stop=true) AS r FROM scope()`
        : `SELECT hunt_update(hunt_id=SocBlitzHuntId, start=true) AS r FROM scope()`,
      { env: { SocBlitzHuntId: huntId }, maxRows: 1 }
    );
  }

  async huntResults(huntId: string, artifact: string, limit = 1000): Promise<QueryResult> {
    return this.vr.query(
      `SELECT * FROM hunt_results(hunt_id=SocBlitzHuntId, artifact=SocBlitzArtifact) LIMIT ${limit}`,
      { env: { SocBlitzHuntId: huntId, SocBlitzArtifact: artifact }, maxRows: limit }
    );
  }

  async huntFlows(huntId: string, limit = 1000): Promise<QueryResult> {
    return this.vr.query(`SELECT * FROM hunt_flows(hunt_id=SocBlitzHuntId) LIMIT ${limit}`, {
      env: { SocBlitzHuntId: huntId },
      maxRows: limit,
    });
  }

  // ---- remediation ----------------------------------------------------

  /** Network-quarantine (or release) an endpoint with Digital Forensics's built-in remediation artifacts. */
  async quarantine(client: VrClient, enable: boolean, message?: string): Promise<{ flow_id: string }> {
    // Windows/Linux/MacOS.Remediation.Quarantine all take RemovePolicy and
    // MessageBox (checked against 0.77): the policy only allows traffic to
    // the Digital Forensics server, so the endpoint stays reachable for forensics.
    const os = client.os.toLowerCase();
    const byOs: Record<string, string> = {
      windows: 'Windows.Remediation.Quarantine',
      linux: 'Linux.Remediation.Quarantine',
      darwin: 'MacOS.Remediation.Quarantine',
    };
    const artifact = byOs[os];
    if (!artifact) throw new Error(`Quarantine is not supported for OS "${client.os || 'unknown'}"`);
    const params: Record<string, string> = {};
    if (!enable) params.RemovePolicy = 'Y';
    if (message) params.MessageBox = message;
    const { flow_id } = await this.collect(client.client_id, [artifact], params, { urgent: true, timeout: 300 });
    return { flow_id };
  }

  // ---- raw ------------------------------------------------------------

  raw(vql: string, env: Record<string, string> = {}, maxRows = 1000): Promise<QueryResult> {
    return this.vr.query(vql, { env, maxRows });
  }
}
