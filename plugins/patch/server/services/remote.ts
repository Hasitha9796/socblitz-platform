/*
 * Endpoint operations over Digital Forensics through the socblitzForensics contract:
 * scan for available updates, install updates, reboot. Each one collects
 * SocBlitz.Patch.Exec on a single client with one of the scripts in ../scripts
 * as the artifact's `Script` parameter and a JSON `Args` document; the
 * script prints ONE JSON document on stdout which is parsed here.
 *
 * Long-running by nature (apt-get update, a Windows Update search, a
 * cumulative update install), so every call is "collect and poll until
 * done" with the timeout from the settings.
 */
import * as fs from 'fs';
import * as path from 'path';
import type { Logger } from '../../../../src/core/server';
import { ARTIFACT, OsFamily } from '../../common';
import type { ForensicsContract } from '../types';

export class RemoteError extends Error {
  constructor(message: string, public readonly statusCode = 500) {
    super(message);
    this.name = 'RemoteError';
  }
}

export interface ScanUpdate {
  name: string; current?: string; candidate?: string; security: boolean; source?: string; arch?: string; title?: string;
  kb?: string; severity?: string; categories?: string[]; cves?: string[]; size?: number; downloaded?: boolean; reboot_behaviour?: number;
}
export interface ScanResult {
  os: OsFamily; distro?: string; kernel?: string; pkg_manager?: string; reboot_required: boolean; reboot_reason?: string;
  last_boot?: string; uptime_seconds?: number; updates: ScanUpdate[]; errors: string[];
}
export interface ApplyResult {
  ok: boolean; rc: number; pkg_manager?: string; installed: Array<{ name: string; from?: string; to?: string }>; failed: string[];
  reboot_required: boolean; log: string;
}
export type PatchMode = 'all' | 'security' | 'selected';

const str = (v: unknown): string => (v === undefined || v === null ? '' : String(v));
const num = (v: unknown): number => (typeof v === 'number' ? v : Number(v) || 0);
const isFlowDone = (state: string) => state === 'FINISHED' || state === 'ERROR';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class RemoteService {
  private artifactInstalled = false;
  private artifactError?: string;
  private readonly scripts: Record<string, string> = {};

  constructor(private readonly forensics: ForensicsContract, private readonly logger: Logger) {}

  get available() { return this.forensics.velociraptor.isConfigured(); }
  get artifactStatus() { return { installed: this.artifactInstalled, error: this.artifactError }; }

  /** (Re)register SocBlitz.Patch.Exec; artifact_set() replaces a same-name definition, so an upgrade brings its own. */
  async installArtifact(): Promise<void> {
    try {
      const definition = fs.readFileSync(path.join(__dirname, '..', 'artifacts', `${ARTIFACT}.yaml`), 'utf8');
      const r = await this.forensics.velociraptor.query(`SELECT artifact_set(definition=SocBlitzDefinition).name AS name FROM scope()`, { env: { SocBlitzDefinition: definition }, maxRows: 1 });
      if (!str(r.rows[0]?.name)) throw new Error(r.log || 'artifact_set returned nothing (does the API identity have ARTIFACT_WRITER?)');
      this.artifactInstalled = true;
      this.artifactError = undefined;
      this.logger.info(`socblitzPatch: registered ${ARTIFACT} on the Digital Forensics server`);
    } catch (e: any) {
      this.artifactInstalled = false;
      this.artifactError = e?.message ?? String(e);
      this.logger.warn(`socblitzPatch: could not register ${ARTIFACT}: ${this.artifactError}`);
    }
  }

  private async ensureArtifact() {
    if (!this.artifactInstalled) await this.installArtifact();
    if (!this.artifactInstalled) throw new RemoteError(`${ARTIFACT} is not registered on the Digital Forensics server: ${this.artifactError}`, 503);
  }

  private script(name: string): string {
    if (!this.scripts[name]) this.scripts[name] = fs.readFileSync(path.join(__dirname, '..', 'scripts', name), 'utf8');
    return this.scripts[name];
  }

  clients() { return this.forensics.vql.searchClients('', 20000); }

  /** Run one script on one client and return the JSON document it printed. */
  private async run(clientId: string, os: OsFamily, base: 'scan' | 'apply' | 'reboot', args: Record<string, unknown>, timeoutSeconds: number): Promise<any> {
    await this.ensureArtifact();
    const win = os === 'windows';
    const params = { Shell: win ? 'powershell' : 'sh', Script: this.script(`${base}.${win ? 'ps1' : 'sh'}`), Args: JSON.stringify(args) };
    const timeout = Math.max(30, Math.min(7200, Math.floor(timeoutSeconds)));
    const { flow_id } = await this.forensics.vql.collect(clientId, [ARTIFACT], params, { timeout, urgent: true, maxRows: 100000 });
    const deadline = Date.now() + (timeout + 30) * 1000;
    let delay = 1500;
    let flow: any;
    for (;;) {
      flow = await this.forensics.vql.getFlow(clientId, flow_id);
      if (flow && isFlowDone(flow.state)) break;
      if (Date.now() > deadline) {
        await this.forensics.vql.cancelFlow(clientId, flow_id).catch(() => undefined);
        throw new RemoteError(`The endpoint did not answer within ${timeout}s (flow ${flow_id}) — is it online?`, 504);
      }
      await sleep(delay);
      delay = Math.min(delay + 500, 5000);
    }
    const r = await this.forensics.vql.flowResults(clientId, flow_id, ARTIFACT, 100000);
    let stdout = '';
    let stderr = '';
    let rc: number | undefined;
    for (const row of r.rows as any[]) {
      stdout += str(row.Stdout);
      stderr += str(row.Stderr);
      if (row.ReturnCode !== undefined && row.ReturnCode !== null) rc = num(row.ReturnCode);
    }
    if (flow.state === 'ERROR' || !r.rows.length) {
      const logs = await this.forensics.vql.flowLogs(clientId, flow_id, 30).catch(() => undefined);
      const detail = [flow.status, ...((logs?.rows ?? []) as any[]).map((l) => str(l.message))].filter(Boolean).slice(-3).join(' | ');
      throw new RemoteError(`${base} failed on the endpoint${detail ? `: ${detail}` : ''}`, 502);
    }
    // The script prints one JSON object; tolerate noise before it (PowerShell banners, apt warnings on stdout).
    const start = stdout.indexOf('{');
    const end = stdout.lastIndexOf('}');
    if (start < 0 || end < start) {
      throw new RemoteError(`${base} returned no JSON (rc ${rc ?? '?'}): ${(stderr || stdout).trim().slice(-400) || 'empty output'}`, 502);
    }
    try {
      return JSON.parse(stdout.slice(start, end + 1));
    } catch (e: any) {
      throw new RemoteError(`${base} returned unparsable JSON: ${e.message}: ${stdout.slice(start, start + 200)}`, 502);
    }
  }

  async scan(clientId: string, os: OsFamily, refresh: boolean, timeoutSeconds: number): Promise<ScanResult> {
    const d = await this.run(clientId, os, 'scan', { refresh }, timeoutSeconds);
    const osOf = (v: string): OsFamily => (v === 'windows' || v === 'darwin' || v === 'linux' ? v : 'unknown');
    return {
      os: osOf(str(d.os)), distro: str(d.distro) || undefined, kernel: str(d.kernel) || undefined, pkg_manager: str(d.pkg_manager) || undefined,
      reboot_required: Boolean(d.reboot_required), reboot_reason: str(d.reboot_reason).trim() || undefined,
      last_boot: str(d.last_boot) || undefined, uptime_seconds: num(d.uptime_seconds),
      updates: (Array.isArray(d.updates) ? d.updates : []).map((u: any) => ({
        name: str(u.name), current: str(u.current) || undefined, candidate: str(u.candidate) || undefined, security: Boolean(u.security),
        source: str(u.source) || undefined, arch: str(u.arch) || undefined, title: str(u.title) || undefined, kb: str(u.kb) || undefined,
        severity: str(u.severity) || undefined, categories: Array.isArray(u.categories) ? u.categories.map(str) : undefined,
        cves: Array.isArray(u.cves) ? u.cves.map(str) : undefined, size: u.size !== undefined ? num(u.size) : undefined,
        downloaded: u.downloaded !== undefined ? Boolean(u.downloaded) : undefined, reboot_behaviour: u.reboot_behaviour !== undefined ? num(u.reboot_behaviour) : undefined,
      })).filter((u: ScanUpdate) => u.name),
      errors: (Array.isArray(d.errors) ? d.errors : []).map(str).filter(Boolean),
    };
  }

  async apply(clientId: string, os: OsFamily, mode: PatchMode, packages: string[], timeoutSeconds: number): Promise<ApplyResult> {
    const d = await this.run(clientId, os, 'apply', { mode, packages }, timeoutSeconds);
    return {
      ok: Boolean(d.ok), rc: num(d.rc), pkg_manager: str(d.pkg_manager) || undefined,
      installed: (Array.isArray(d.installed) ? d.installed : []).map((i: any) => ({ name: str(i.name), from: str(i.from) || undefined, to: str(i.to) || undefined })),
      failed: (Array.isArray(d.failed) ? d.failed : []).map(str), reboot_required: Boolean(d.reboot_required), log: str(d.log),
    };
  }

  async reboot(clientId: string, os: OsFamily, delaySeconds = 60): Promise<{ ok: boolean; scheduled_in_seconds: number }> {
    const d = await this.run(clientId, os, 'reboot', { delay_seconds: Math.max(5, Math.min(3600, Math.floor(delaySeconds))) }, 120);
    return { ok: Boolean(d.ok), scheduled_in_seconds: num(d.scheduled_in_seconds) };
  }
}
