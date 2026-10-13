/*
 * Server-side client for the Wazuh manager API. The SOC overview only uses it
 * for two read-only lookups: the agent connection summary (KPI strip and the
 * AGENTS health light) and the MITRE ATT&CK database (technique -> tactics,
 * so the coverage matrix puts each technique under the right columns).
 *
 * Credentials are the dashboard's own: the `hosts:` entry in the wazuh
 * plugin's wazuh.yml. The file is only readable by the dashboard's service
 * user, which is who runs this code.
 */
import * as fs from 'fs';
import * as https from 'https';
import * as http from 'http';
import * as yaml from 'js-yaml';

interface HostEntry { url: string; port: number; username: string; password: string }

export class ManagerApi {
  private host?: HostEntry;
  private token?: string;
  private tokenAt = 0;

  constructor(private readonly configPath: string) {}

  /** Whether the wazuh.yml hosts entry could be read. Cheap; re-reads on every call. */
  available(): { ok: boolean; error?: string } {
    try {
      this.readHost();
      return { ok: true };
    } catch (e: any) {
      return { ok: false, error: e.message };
    }
  }

  private readHost(): HostEntry {
    let raw: string;
    try {
      raw = fs.readFileSync(this.configPath, 'utf8');
    } catch (e: any) {
      throw new Error(`Cannot read ${this.configPath}: ${e.message}`);
    }
    const doc = yaml.load(raw) as any;
    const hosts: any[] = Array.isArray(doc?.hosts) ? doc.hosts : [];
    if (!hosts.length) throw new Error(`${this.configPath} has no hosts: entry (configure an API host in the dashboard first)`);
    const first = hosts[0];
    const entry = first && typeof first === 'object' ? (Object.values(first)[0] as any) : undefined;
    if (!entry?.url || !entry?.username || !entry?.password) {
      throw new Error(`${this.configPath}: the first hosts: entry is missing url/username/password`);
    }
    this.host = { url: String(entry.url), port: Number(entry.port) || 55000, username: String(entry.username), password: String(entry.password) };
    return this.host;
  }

  private async raw(method: string, path: string, body?: any, auth?: string): Promise<{ status: number; json: any }> {
    const host = this.host ?? this.readHost();
    const base = new URL(host.url);
    const isHttps = base.protocol === 'https:';
    const payload = body === undefined ? undefined : JSON.stringify(body);
    return new Promise((resolve, reject) => {
      const req = (isHttps ? https : http).request(
        {
          method,
          hostname: base.hostname,
          port: host.port,
          path,
          // The manager's API certificate is self-signed on every stock
          // install and the wazuh plugin itself does not verify it either.
          rejectUnauthorized: false,
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
            ...(auth ? { Authorization: auth } : {}),
          },
          timeout: 30000,
        },
        (res) => {
          const chunks: Buffer[] = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            let json: any = undefined;
            try {
              json = text ? JSON.parse(text) : undefined;
            } catch {
              json = { raw: text };
            }
            resolve({ status: res.statusCode ?? 0, json });
          });
        }
      );
      req.on('timeout', () => req.destroy(new Error('Wazuh API request timed out')));
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  private async login(force = false): Promise<string> {
    // Tokens live 15 minutes by default; refresh a little early.
    if (!force && this.token && Date.now() - this.tokenAt < 12 * 60 * 1000) return this.token;
    const host = this.host ?? this.readHost();
    const basic = 'Basic ' + Buffer.from(`${host.username}:${host.password}`).toString('base64');
    const r = await this.raw('POST', '/security/user/authenticate', undefined, basic);
    const token = r.json?.data?.token;
    if (r.status !== 200 || !token) {
      throw new Error(`Wazuh API login failed (${r.status}): ${r.json?.detail ?? r.json?.message ?? 'no token'}`);
    }
    this.token = token;
    this.tokenAt = Date.now();
    return token;
  }

  async request(method: string, path: string, body?: any): Promise<any> {
    let token = await this.login();
    let r = await this.raw(method, path, body, `Bearer ${token}`);
    if (r.status === 401) {
      token = await this.login(true);
      r = await this.raw(method, path, body, `Bearer ${token}`);
    }
    if (r.status >= 400 || (r.json && r.json.error && r.json.error !== 0)) {
      const msg = r.json?.detail ?? r.json?.message ?? r.json?.title ?? `HTTP ${r.status}`;
      throw new Error(`Wazuh API ${method} ${path}: ${msg}`);
    }
    return r.json;
  }

  async agentSummary(): Promise<{ active: number; total: number; disconnected: number }> {
    const r = await this.request('GET', '/agents/summary/status');
    const c = r?.data?.connection ?? {};
    return { active: Number(c.active) || 0, total: Number(c.total) || 0, disconnected: Number(c.disconnected) || 0 };
  }

  /** technique external id (T1110, T1110.001) -> { name, tactic names }. */
  async mitreTechniques(): Promise<Map<string, { name: string; tactics: string[] }>> {
    const tactics = new Map<string, string>();
    const t = await this.request('GET', '/mitre/tactics?limit=500&select=id,name');
    for (const it of t?.data?.affected_items ?? []) tactics.set(it.id, it.name);
    const out = new Map<string, { name: string; tactics: string[] }>();
    let offset = 0;
    for (;;) {
      const r = await this.request('GET', `/mitre/techniques?limit=500&offset=${offset}&select=external_id,name,tactics`);
      const items: any[] = r?.data?.affected_items ?? [];
      for (const it of items) {
        if (!it.external_id) continue;
        out.set(it.external_id, { name: it.name, tactics: (it.tactics ?? []).map((id: string) => tactics.get(id)).filter(Boolean) });
      }
      offset += items.length;
      if (!items.length || offset >= (r?.data?.total_affected_items ?? 0)) break;
    }
    return out;
  }
}
