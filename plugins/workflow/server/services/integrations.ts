/*
 * Outbound integrations: Case Management, chat/webhook notifications and
 * threat-intel lookups. All server-side, with the plugin's own identity.
 */
import * as http from 'http';
import * as https from 'https';
import * as fs from 'fs';
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import type { WorkflowSettings } from '../../common';

// ------------------------------------------------------------ HTTP

export interface HttpResult { status: number; json?: any; text: string }

export function httpRequest(
  url: string,
  opts: { method?: string; headers?: Record<string, string>; body?: any; timeoutMs?: number; insecure?: boolean } = {}
): Promise<HttpResult> {
  const u = new URL(url);
  const payload = opts.body === undefined ? undefined : typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body);
  const isHttps = u.protocol === 'https:';
  if (!isHttps && u.protocol !== 'http:') return Promise.reject(new Error(`Unsupported URL scheme ${u.protocol}`));
  return new Promise((resolve, reject) => {
    const req = (isHttps ? https : http).request(
      {
        method: opts.method ?? (payload ? 'POST' : 'GET'),
        hostname: u.hostname,
        port: u.port || (isHttps ? 443 : 80),
        path: `${u.pathname}${u.search}`,
        rejectUnauthorized: !opts.insecure,
        headers: {
          Accept: 'application/json',
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(payload)) } : {}),
          ...(opts.headers ?? {}),
        },
        timeout: opts.timeoutMs ?? 20000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json: any;
          try { json = text ? JSON.parse(text) : undefined; } catch { json = undefined; }
          resolve({ status: res.statusCode ?? 0, json, text });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error(`HTTP request to ${u.host} timed out`)));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

const isLocal = (url: string) => { try { return ['127.0.0.1', 'localhost', '::1'].includes(new URL(url).hostname); } catch { return false; } };

// ------------------------------------------------------------ Cases

export interface CaseRef { id: string; case_number?: string; deduplicated?: boolean }
export interface LinkedAlert {
  alert_id: string; index: string; rule_id: number; rule_description: string; rule_level: number; rule_groups: string[];
  agent_id: string; agent_name: string; timestamp: string; manager_name?: string; full_log?: string;
}

/**
 * Case Management (wazuhCaseManagement). Preferred path: its CaseService
 * module, loaded in-process from the installed plugin and driven with the
 * internal OpenSearch client - exactly what its own external API does, but
 * with no API key to provision. Fallback: the external REST API with the key
 * from Settings (for split installs where the plugin isn't on this node).
 */
export class CaseBackend {
  private svc: any;
  private loadError?: string;
  /** Per dedupe-key chains: runs started by the same poll must not race "find open case → create". */
  private readonly locks = new Map<string, Promise<unknown>>();

  /** Run fn exclusively for this key (in this process). */
  async exclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(fn);
    this.locks.set(key, next);
    try { return await next; } finally { if (this.locks.get(key) === next) this.locks.delete(key); }
  }

  constructor(private readonly client: OpenSearchClient, servicePath: string, private readonly logger: Logger) {
    try {
      if (fs.existsSync(servicePath)) {
        // eslint-disable-next-line @typescript-eslint/no-var-requires
        this.svc = require(servicePath).CaseService;
        if (!this.svc?.createCase) throw new Error('CaseService.createCase not found');
      } else {
        this.loadError = `${servicePath} not found`;
      }
    } catch (e: any) {
      this.svc = undefined;
      this.loadError = e?.message ?? String(e);
    }
    if (!this.svc) this.logger.info(`socblitzWorkflow: Case Management service not loaded in-process (${this.loadError}); using its REST API when a key is set`);
  }

  mode(s: WorkflowSettings): 'in_process' | 'api' | 'none' {
    if (this.svc) return 'in_process';
    return s.case_api_key ? 'api' : 'none';
  }

  status(s: WorkflowSettings): { ok: boolean; error?: string } {
    const m = this.mode(s);
    return m === 'none' ? { ok: false, error: `Case Management not reachable: ${this.loadError ?? 'not installed'}; set an API key in Settings` } : { ok: true };
  }

  private async api(s: WorkflowSettings, method: string, path: string, body?: any): Promise<any> {
    const url = `${s.case_api_url.replace(/\/$/, '')}/api/wazuh-case-management/external${path}`;
    const r = await httpRequest(url, {
      method, body, insecure: isLocal(url),
      headers: { 'x-cm-api-key': s.case_api_key, 'osd-xsrf': 'true' },
    });
    if (r.status >= 300) throw new Error(`Case API ${method} ${path}: HTTP ${r.status} ${r.json?.message ?? r.text.slice(0, 200)}`);
    return r.json;
  }

  private need(s: WorkflowSettings) {
    if (this.mode(s) === 'none') throw new Error(`Case Management is not reachable (${this.loadError ?? 'not installed'}). Set a Case Management API key in Workflows › Settings.`);
  }

  async findOpenByTag(s: WorkflowSettings, tag: string): Promise<CaseRef | undefined> {
    this.need(s);
    const r = this.svc
      ? await this.svc.listCases(this.client, { tags: tag, per_page: 20, page: 1 })
      : await this.api(s, 'GET', `/cases?tags=${encodeURIComponent(tag)}&per_page=20`);
    const items: any[] = r?.cases ?? r?.items ?? r?.data ?? (Array.isArray(r) ? r : []);
    const open = items.find((c) => !['resolved', 'closed'].includes(c.status));
    return open ? { id: open.id, case_number: open.case_id } : undefined;
  }

  async create(s: WorkflowSettings, payload: { title: string; description: string; severity: string; priority: string; category: string; tags: string[]; assignee?: string | null }, actor: string): Promise<CaseRef> {
    this.need(s);
    const body = { ...payload, assignee: payload.assignee || null };
    const c = this.svc ? await this.svc.createCase(this.client, body, actor) : await this.api(s, 'POST', '/cases', body);
    return { id: c.id, case_number: c.case_id };
  }

  async comment(s: WorkflowSettings, id: string, content: string, actor: string): Promise<void> {
    this.need(s);
    if (this.svc) {
      const r = await this.svc.addComment(this.client, id, content, actor);
      if (!r) throw new Error(`Case ${id} not found`);
    } else await this.api(s, 'POST', `/cases/${encodeURIComponent(id)}/comments`, { content, author: actor });
  }

  private async current(s: WorkflowSettings, id: string): Promise<any> {
    try { return this.svc ? await this.svc.getCase(this.client, id) : await this.api(s, 'GET', `/cases/${encodeURIComponent(id)}`); } catch { return undefined; }
  }

  /** Returns false when the case already carries this observable (re-used, de-duplicated cases). */
  async observable(s: WorkflowSettings, id: string, o: { type: string; value: string; description?: string; is_ioc: boolean }, actor: string): Promise<boolean> {
    this.need(s);
    const cur = await this.current(s, id);
    if ((cur?.observables ?? []).some((x: any) => x.type === o.type && String(x.value).toLowerCase() === o.value.toLowerCase())) return false;
    if (this.svc) {
      const r = await this.svc.addObservable(this.client, id, { tlp: 'AMBER', ...o }, actor);
      if (!r) throw new Error(`Case ${id} not found`);
    } else await this.api(s, 'POST', `/cases/${encodeURIComponent(id)}/observables`, o);
    return true;
  }

  /** 'unchanged' when already there; 'refused' when Case Management doesn't allow the transition. */
  async status_(s: WorkflowSettings, id: string, status: string, actor: string): Promise<{ result: 'changed' | 'unchanged' | 'refused'; from?: string; error?: string }> {
    this.need(s);
    const from = (await this.current(s, id))?.status;
    if (from === status) return { result: 'unchanged', from };
    if (this.svc) {
      const r = await this.svc.changeStatus(this.client, id, status, actor);
      if (r && r.success === false) return { result: 'refused', from, error: r.error };
      return { result: 'changed', from };
    }
    await this.api(s, 'PUT', `/cases/${encodeURIComponent(id)}/status`, { status });
    return { result: 'changed', from };
  }

  /** Link the triggering alert (in-process only; the external API has no route for it). */
  async linkAlert(id: string, alert: LinkedAlert, actor: string): Promise<boolean> {
    if (!this.svc?.linkAlert) return false;
    await this.svc.linkAlert(this.client, id, alert, actor);
    return true;
  }
}

// ------------------------------------------------------------ notifications

export async function sendSlack(url: string, text: string): Promise<void> {
  const r = await httpRequest(url, { body: { text } });
  if (r.status >= 300) throw new Error(`Slack webhook: HTTP ${r.status} ${r.text.slice(0, 200)}`);
}

/** Teams "Workflows" (Power Automate) webhooks and legacy connectors both accept an Adaptive Card message. */
export async function sendTeams(url: string, title: string, text: string): Promise<void> {
  const card = {
    type: 'message',
    attachments: [{
      contentType: 'application/vnd.microsoft.card.adaptive',
      content: {
        $schema: 'http://adaptivecards.io/schemas/adaptive-card.json', type: 'AdaptiveCard', version: '1.4',
        body: [
          { type: 'TextBlock', text: title, weight: 'Bolder', size: 'Medium', wrap: true },
          { type: 'TextBlock', text, wrap: true },
        ],
      },
    }],
  };
  const r = await httpRequest(url, { body: card });
  if (r.status >= 300) throw new Error(`Teams webhook: HTTP ${r.status} ${r.text.slice(0, 200)}`);
}

export async function sendWebhook(url: string, body: string, header?: string): Promise<number> {
  const headers: Record<string, string> = {};
  if (header && header.includes(':')) {
    const i = header.indexOf(':');
    headers[header.slice(0, i).trim()] = header.slice(i + 1).trim();
  }
  let payload: any = body;
  try { payload = JSON.parse(body); } catch { /* send as-is */ }
  const r = await httpRequest(url, { body: payload, headers });
  if (r.status >= 300) throw new Error(`Webhook: HTTP ${r.status} ${r.text.slice(0, 200)}`);
  return r.status;
}

// ------------------------------------------------------------ threat intel

export interface IntelResult { checked: string[]; malicious: boolean; score: number; sources: Record<string, any>; summary: string }

export async function threatIntel(s: WorkflowSettings, type: string, indicator: string): Promise<IntelResult> {
  const out: IntelResult = { checked: [], malicious: false, score: 0, sources: {}, summary: '' };
  const notes: string[] = [];
  if (!indicator || indicator === 'none') {
    out.summary = 'nothing to look up';
    return out;
  }
  if (type === 'ip' && s.abuseipdb_key) {
    const r = await httpRequest(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator)}&maxAgeInDays=90`, { headers: { Key: s.abuseipdb_key } });
    if (r.status === 200 && r.json?.data) {
      const d = r.json.data;
      out.checked.push('abuseipdb');
      out.sources.abuseipdb = { confidence: d.abuseConfidenceScore, reports: d.totalReports, isp: d.isp, usage: d.usageType, country: d.countryCode, tor: d.isTor };
      out.score = Math.max(out.score, Number(d.abuseConfidenceScore) || 0);
      if ((Number(d.abuseConfidenceScore) || 0) >= 75) out.malicious = true;
      notes.push(`AbuseIPDB ${d.abuseConfidenceScore}% (${d.totalReports} reports)`);
    } else notes.push(`AbuseIPDB HTTP ${r.status}`);
  }
  if (s.virustotal_key) {
    const id = type === 'url' ? Buffer.from(indicator).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_') : encodeURIComponent(indicator);
    const path = { ip: 'ip_addresses', domain: 'domains', url: 'urls', hash: 'files' }[type] ?? 'ip_addresses';
    const r = await httpRequest(`https://www.virustotal.com/api/v3/${path}/${id}`, { headers: { 'x-apikey': s.virustotal_key } });
    if (r.status === 200) {
      const st = r.json?.data?.attributes?.last_analysis_stats ?? {};
      const mal = Number(st.malicious) || 0;
      const total = Object.values(st).reduce((a: number, b: any) => a + (Number(b) || 0), 0) as number;
      out.checked.push('virustotal');
      out.sources.virustotal = { malicious: mal, suspicious: st.suspicious, total, reputation: r.json?.data?.attributes?.reputation };
      out.score = Math.max(out.score, total ? Math.round((mal / total) * 100) : 0);
      if (mal >= 3) out.malicious = true;
      notes.push(`VirusTotal ${mal}/${total} engines`);
    } else notes.push(r.status === 404 ? 'VirusTotal: unknown' : `VirusTotal HTTP ${r.status}`);
  }
  if (!out.checked.length && !notes.length) notes.push('no threat-intel API key configured — skipped');
  out.summary = notes.join('; ');
  return out;
}
