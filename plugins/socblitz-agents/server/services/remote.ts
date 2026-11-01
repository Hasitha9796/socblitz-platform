/*
 * Endpoint management over Digital Forensics. Every operation is one of the
 * SocBlitz.* artifacts in ../artifacts collected on a single client through
 * socblitzForensics' connection; user input travels as artifact parameters (the
 * artifacts pass it on as argv / env / file contents, never spliced into a
 * command line).
 *
 * Quick operations (list a directory, processes, services, kill, service
 * control, file upload) are "collect and wait": the flow is polled here
 * until it finishes, within remoteWaitSeconds. Shell commands and scripts
 * can run for a long time, so exec() returns the flow id and the caller
 * polls execStatus().
 */
import * as fs from 'fs';
import * as path from 'path';
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import {
  ARTIFACT, LIMITS, RemoteClient, RemoteEndpoint, ExecResult, FileEntry, ProcessEntry, ServiceEntry,
  StatsSample, FleetStatsRow, Shell,
} from '../../common';
import type { ForensicsContract, VrClientInfo, QueryResult } from '../types';

export class RemoteError extends Error {
  constructor(message: string, public readonly statusCode = 500) {
    super(message);
    this.name = 'RemoteError';
  }
}

const str = (v: unknown): string => (v === undefined || v === null ? '' : String(v));
const num = (v: unknown): number => (typeof v === 'number' ? v : Number(v) || 0);
/**
 * A flow is queued (WAITING), then IN_PROGRESS, then FINISHED or ERROR;
 * socblitzForensics folds the first two into RUNNING but an older build may not,
 * so decide on the terminal states rather than on the name of the busy one.
 */
const isFlowDone = (state: string) => state === 'FINISHED' || state === 'ERROR';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export const toRemoteClient = (c: VrClientInfo): RemoteClient => ({
  client_id: c.client_id,
  hostname: c.hostname,
  fqdn: c.fqdn,
  os: c.os,
  release: c.release,
  online: c.online,
  last_seen_at: c.last_seen_at,
  last_ip: c.last_ip,
  agent_version: c.agent_version,
});

export class RemoteService {
  private artifactsInstalled = false;
  private artifactsError?: string;

  constructor(
    private readonly forensics: ForensicsContract,
    private readonly waitSeconds: number,
    private readonly logger: Logger
  ) {}

  get available() {
    return this.forensics.velociraptor.isConfigured();
  }

  get artifactStatus() {
    return { installed: this.artifactsInstalled, error: this.artifactsError };
  }

  serverInfo() {
    return this.forensics.vql.serverInfo();
  }

  // ---- artifacts ------------------------------------------------------

  /**
   * (Re)register the SocBlitz.* artifacts from ../artifacts on the server. Safe
   * to run on every start: artifact_set() replaces a definition of the same
   * name, so an upgraded plugin brings its own artifact versions along.
   */
  async installArtifacts(): Promise<void> {
    const dir = path.join(__dirname, '..', 'artifacts');
    let files: string[];
    try {
      files = fs.readdirSync(dir).filter((f) => f.endsWith('.yaml')).sort();
    } catch (e: any) {
      this.artifactsError = `artifact directory unreadable: ${e.message}`;
      return;
    }
    try {
      for (const f of files) {
        const definition = fs.readFileSync(path.join(dir, f), 'utf8');
        const r = await this.forensics.velociraptor.query(
          `SELECT artifact_set(definition=SocBlitzDefinition).name AS name FROM scope()`,
          { env: { SocBlitzDefinition: definition }, maxRows: 1 }
        );
        const name = str(r.rows[0]?.name);
        if (!name) throw new Error(`${f}: ${r.log || 'artifact_set returned nothing (does the API identity have ARTIFACT_WRITER?)'}`);
      }
      this.artifactsInstalled = true;
      this.artifactsError = undefined;
      this.logger.info(`socblitzAgents: registered ${files.length} SocBlitz.* artifacts on the Digital Forensics server`);
    } catch (e: any) {
      this.artifactsInstalled = false;
      this.artifactsError = e?.message ?? String(e);
      this.logger.warn(`socblitzAgents: could not register artifacts: ${this.artifactsError}`);
    }
  }

  /** Make sure artifacts are there before the first real use (start() may have raced the server). */
  private async ensureArtifacts() {
    if (!this.artifactsInstalled) await this.installArtifacts();
    if (!this.artifactsInstalled) throw new RemoteError(`SocBlitz artifacts are not registered on the Digital Forensics server: ${this.artifactsError}`, 503);
  }

  // ---- endpoints ------------------------------------------------------

  async clients(): Promise<RemoteClient[]> {
    return (await this.forensics.vql.searchClients('', 20000)).map(toRemoteClient);
  }

  async client(clientId: string): Promise<RemoteClient> {
    const c = await this.forensics.vql.getClient(clientId);
    if (!c) throw new RemoteError(`Digital Forensics client ${clientId} not found`, 404);
    return toRemoteClient(c);
  }

  /** Wazuh agents (from wazuh-monitoring-*, through the caller's session) joined with Digital Forensics clients. */
  async endpoints(os: OpenSearchClient): Promise<RemoteEndpoint[]> {
    const [agents, clients] = await Promise.all([
      this.forensics.wazuh.listAgents(os),
      this.forensics.vql.searchClients('', 20000),
    ]);
    return this.forensics.wazuh.correlate(agents, clients).map((e) => ({
      agent_id: e.wazuh?.id,
      hostname: e.hostname,
      client: e.velociraptor ? toRemoteClient(e.velociraptor) : undefined,
      match: e.match,
    }));
  }

  // ---- collect helpers -----------------------------------------------

  private async collect(clientId: string, artifact: string, params: Record<string, string>, timeout: number) {
    await this.ensureArtifacts();
    const { flow_id } = await this.forensics.vql.collect(clientId, [artifact], params, { timeout, urgent: true, maxRows: 100000 });
    return flow_id;
  }

  private async waitForFlow(clientId: string, flowId: string, maxSeconds: number) {
    const deadline = Date.now() + maxSeconds * 1000;
    let delay = 700;
    for (;;) {
      const flow = await this.forensics.vql.getFlow(clientId, flowId);
      if (flow && isFlowDone(flow.state)) return flow;
      if (Date.now() > deadline) {
        throw new RemoteError(
          `The endpoint did not answer within ${maxSeconds}s (flow ${flowId} is still running — is it online?)`,
          504
        );
      }
      await sleep(delay);
      delay = Math.min(delay + 300, 2500);
    }
  }

  private async collectAndWait(clientId: string, artifact: string, params: Record<string, string>, timeout = this.waitSeconds): Promise<QueryResult> {
    const flowId = await this.collect(clientId, artifact, params, timeout);
    const flow = await this.waitForFlow(clientId, flowId, timeout);
    const results = await this.forensics.vql.flowResults(clientId, flowId, artifact, 100000);
    if (flow.state === 'ERROR' || (flow.state !== 'FINISHED' && !results.rows.length)) {
      const logs = await this.forensics.vql.flowLogs(clientId, flowId, 50).catch(() => undefined);
      const detail = flow.status || flow.raw?.status || logs?.rows.map((r: any) => str(r.message)).filter(Boolean).slice(-3).join(' | ');
      throw new RemoteError(`${artifact} failed on the endpoint${detail ? `: ${detail}` : ''}`, 502);
    }
    return results;
  }

  // ---- shell ----------------------------------------------------------

  async exec(clientId: string, shell: Shell, script: string, timeoutSeconds = LIMITS.execTimeoutDefault): Promise<{ flow_id: string }> {
    if (Buffer.byteLength(script) > LIMITS.scriptMaxBytes) throw new RemoteError('Script too large', 413);
    const timeout = Math.max(10, Math.min(LIMITS.execTimeoutMax, Math.floor(timeoutSeconds)));
    const flow_id = await this.collect(clientId, ARTIFACT.exec, { Shell: shell, Script: script }, timeout);
    return { flow_id };
  }

  async execStatus(clientId: string, flowId: string): Promise<ExecResult> {
    const flow = await this.forensics.vql.getFlow(clientId, flowId);
    if (!flow) throw new RemoteError(`Flow ${flowId} not found`, 404);
    const out: ExecResult = {
      flow_id: flowId,
      state: isFlowDone(flow.state) ? (flow.state as ExecResult['state']) : 'RUNNING',
      stdout: '',
      stderr: '',
      started_at: flow.start_time ? Math.round(flow.start_time / 1000) : undefined,
      finished_at: isFlowDone(flow.state) && flow.active_time ? Math.round(flow.active_time / 1000) : undefined,
    };
    if (out.state === 'RUNNING') return out;
    const r = await this.forensics.vql.flowResults(clientId, flowId, ARTIFACT.exec, 100000);
    // execve() emits a row per output chunk; the last one carries the exit code.
    for (const row of r.rows) {
      out.stdout += str(row.Stdout);
      out.stderr += str(row.Stderr);
      if (row.ReturnCode !== undefined && row.ReturnCode !== null) out.return_code = num(row.ReturnCode);
      if (row.Shell) out.shell = str(row.Shell);
    }
    if (flow.state === 'ERROR' || !r.rows.length) {
      const logs = await this.forensics.vql.flowLogs(clientId, flowId, 50).catch(() => undefined);
      out.log = [flow.status, ...(logs?.rows ?? []).map((l: any) => str(l.message))].filter(Boolean).slice(-5).join('\n');
    }
    return out;
  }

  cancel(clientId: string, flowId: string) {
    return this.forensics.vql.cancelFlow(clientId, flowId);
  }

  // ---- files ----------------------------------------------------------

  async ls(clientId: string, dir: string): Promise<FileEntry[]> {
    const r = await this.collectAndWait(clientId, ARTIFACT.ls, { Path: dir || '/' });
    return r.rows.map((row: any) => ({
      path: str(row.OSPath),
      name: str(row.Name),
      size: num(row.Size),
      mode: str(row.Mode),
      is_dir: Boolean(row.IsDir),
      is_link: Boolean(row.IsLink),
      mtime: str(row.Mtime) || undefined,
      atime: str(row.Atime) || undefined,
      ctime: str(row.Ctime) || undefined,
    }));
  }

  /**
   * Pull one file: the artifact uploads it into the server's file store,
   * then it is read back through the API (base64 over gRPC — hence the
   * size ceiling in LIMITS).
   */
  async fetch(clientId: string, filePath: string): Promise<{ name: string; size: number; data: Buffer }> {
    const flowId = await this.collect(clientId, ARTIFACT.fetch, { Path: filePath }, this.waitSeconds * 2);
    const flow = await this.waitForFlow(clientId, flowId, this.waitSeconds * 2);
    const results = await this.forensics.vql.flowResults(clientId, flowId, ARTIFACT.fetch, 10);
    const row: any = results.rows[0];
    if (flow.state === 'ERROR' || !row) {
      const logs = await this.forensics.vql.flowLogs(clientId, flowId, 20).catch(() => undefined);
      const detail = (logs?.rows ?? []).map((l: any) => str(l.message)).filter((m) => /error|denied|no such|not found|cannot/i.test(m)).pop();
      throw new RemoteError(`Could not read ${filePath} on the endpoint${detail ? `: ${detail}` : ''}`, 502);
    }
    if (row.Upload?.Error) throw new RemoteError(`Upload failed: ${str(row.Upload.Error)}`, 502);
    const size = num(row.Size);
    if (size > LIMITS.downloadMaxBytes) throw new RemoteError(`File is ${size} bytes; the browser download limit is ${LIMITS.downloadMaxBytes}`, 413);
    const uploads = await this.forensics.vql.flowUploads(clientId, flowId, 5);
    const vfsPath = str((uploads.rows[0] as any)?.vfs_path);
    if (!vfsPath) throw new RemoteError('The endpoint reported success but no upload was recorded', 502);
    const data = await this.forensics.velociraptor.query(
      `SELECT base64encode(string=read_file(filename=SocBlitzVfsPath, accessor="fs", length=${LIMITS.downloadMaxBytes + 1024})) AS Data FROM scope()`,
      { env: { SocBlitzVfsPath: vfsPath }, maxRows: 1, timeoutSeconds: 120 }
    );
    const b64 = str((data.rows[0] as any)?.Data);
    return { name: path.posix.basename(filePath.replace(/\\/g, '/')) || 'download', size, data: Buffer.from(b64, 'base64') };
  }

  async put(clientId: string, filePath: string, contentBase64: string): Promise<{ path: string; size: number }> {
    const bytes = Buffer.from(contentBase64, 'base64');
    if (bytes.length > LIMITS.uploadMaxBytes) throw new RemoteError(`Upload limit is ${LIMITS.uploadMaxBytes} bytes`, 413);
    const r = await this.collectAndWait(clientId, ARTIFACT.put, { Path: filePath, ContentBase64: contentBase64 });
    const row: any = r.rows[0] ?? {};
    return { path: str(row.Path) || filePath, size: num(row.Size) };
  }

  // ---- processes ------------------------------------------------------

  async processes(clientId: string): Promise<ProcessEntry[]> {
    const r = await this.collectAndWait(clientId, ARTIFACT.pslist, {});
    return r.rows.map((row: any) => ({
      pid: num(row.Pid),
      ppid: num(row.Ppid),
      name: str(row.Name),
      username: str(row.Username),
      exe: str(row.Exe),
      command_line: str(row.CommandLine),
      memory: num(row.Memory),
      cpu_seconds: num(row.CpuSeconds),
      create_time: str(row.CreateTime) || undefined,
      threads: row.Threads === null || row.Threads === undefined ? undefined : num(row.Threads),
    }));
  }

  async kill(clientId: string, pid: number): Promise<{ pid: number; name: string; result: string }> {
    const r = await this.collectAndWait(clientId, ARTIFACT.kill, { Pid: String(Math.floor(pid)) });
    const row: any = r.rows[0];
    if (!row) throw new RemoteError(`No process with PID ${pid}`, 404);
    return { pid, name: str(row.Name), result: str(row.Result) };
  }

  // ---- services -------------------------------------------------------

  async services(clientId: string): Promise<ServiceEntry[]> {
    const r = await this.collectAndWait(clientId, ARTIFACT.services, {});
    return r.rows.map((row: any) => ({
      name: str(row.Name),
      display_name: str(row.DisplayName),
      state: str(row.State),
      start_mode: str(row.StartMode),
      pid: num(row.Pid),
      path: str(row.Path),
      user: str(row.User),
      description: str(row.Description),
    }));
  }

  async serviceControl(clientId: string, name: string, action: 'start' | 'stop' | 'restart') {
    const r = await this.collectAndWait(clientId, ARTIFACT.serviceControl, { Name: name, Action: action });
    const row: any = r.rows[0] ?? {};
    return { name, action, stdout: str(row.Stdout), stderr: str(row.Stderr), return_code: num(row.ReturnCode) };
  }

  // ---- monitoring -----------------------------------------------------

  /** Is SocBlitz.Monitor.Stats in the server's client-event (all clients) list? */
  async monitoringEnabled(): Promise<boolean> {
    const r = await this.forensics.velociraptor.query(`SELECT get_client_monitoring() AS m FROM scope()`, { maxRows: 1 });
    const m: any = (r.rows[0] as any)?.m ?? {};
    const list: string[] = m?.artifacts?.artifacts ?? [];
    return list.includes(ARTIFACT.monitor);
  }

  async setMonitoring(enabled: boolean, frequencySeconds: number): Promise<void> {
    await this.ensureArtifacts();
    const freq = String(Math.max(15, Math.min(3600, Math.floor(frequencySeconds))));
    // add_client_monitoring() replaces the entry for the same artifact, so
    // re-enabling with a new frequency is one call; there is no separate
    // "update".
    if (enabled) {
      await this.forensics.velociraptor.query(
        `SELECT add_client_monitoring(artifact=SocBlitzArtifact, parameters=dict(Frequency=SocBlitzFreq)) AS r FROM scope()`,
        { env: { SocBlitzArtifact: ARTIFACT.monitor, SocBlitzFreq: freq }, maxRows: 1 }
      );
    } else {
      await this.forensics.velociraptor.query(`SELECT rm_client_monitoring(artifact=SocBlitzArtifact) AS r FROM scope()`, {
        env: { SocBlitzArtifact: ARTIFACT.monitor },
        maxRows: 1,
      });
    }
  }

  private toSample(row: any): StatsSample {
    return {
      timestamp: num(row.Timestamp),
      cpu_percent: num(row.CPUPercent),
      mem_total: num(row.MemTotal),
      mem_used: num(row.MemUsed),
      mem_used_percent: num(row.MemUsedPercent),
      disks: Array.isArray(row.Disks)
        ? row.Disks.map((d: any) => ({ mount: str(d.Mount), total: num(d.Total), used: num(d.Used), used_percent: num(d.UsedPercent) }))
        : [],
      uptime: num(row.Uptime),
    };
  }

  /** Latest sample per client, for every client, plus the client record. */
  async fleetLatest(windowSeconds: number): Promise<FleetStatsRow[]> {
    const clients = await this.forensics.vql.searchClients('', 20000);
    const r = await this.forensics.velociraptor.query(
      `SELECT * FROM foreach(row={ SELECT client_id FROM clients() }, query={
         SELECT client_id AS _cid, Timestamp, CPUPercent, MemTotal, MemUsed, MemUsedPercent, Disks, Uptime
         FROM monitoring(client_id=client_id, artifact=SocBlitzArtifact, start_time=now() - ${Math.floor(windowSeconds)})
         ORDER BY Timestamp DESC LIMIT 1 })`,
      { env: { SocBlitzArtifact: ARTIFACT.monitor }, maxRows: 50000, timeoutSeconds: 120 }
    );
    const latest = new Map<string, StatsSample>();
    for (const row of r.rows as any[]) latest.set(str(row._cid), this.toSample(row));
    return clients.map((c) => {
      const sample = latest.get(c.client_id);
      return { client: toRemoteClient(c), hostname: c.hostname || c.fqdn || c.client_id, sample, stale: !sample };
    });
  }

  async series(clientId: string, hours: number, maxPoints = 2000): Promise<StatsSample[]> {
    const secs = Math.max(600, Math.min(30 * 24 * 3600, Math.floor(hours * 3600)));
    const r = await this.forensics.velociraptor.query(
      `SELECT Timestamp, CPUPercent, MemTotal, MemUsed, MemUsedPercent, Disks, Uptime
       FROM monitoring(client_id=SocBlitzClientId, artifact=SocBlitzArtifact, start_time=now() - ${secs})
       ORDER BY Timestamp`,
      { env: { SocBlitzClientId: clientId, SocBlitzArtifact: ARTIFACT.monitor }, maxRows: 200000, timeoutSeconds: 120 }
    );
    const all = r.rows.map((row) => this.toSample(row)).filter((s) => s.timestamp > 0);
    if (all.length <= maxPoints) return all;
    // Thin evenly so charts stay light on long ranges.
    const step = all.length / maxPoints;
    const out: StatsSample[] = [];
    for (let i = 0; i < all.length; i += step) out.push(all[Math.floor(i)]);
    return out;
  }
}
