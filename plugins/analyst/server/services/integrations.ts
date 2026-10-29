/*
 * Case Management (cases + its SMTP relay) and threat-intel lookups.
 *
 * Case Management's server services are require()d in-process from the
 * installed plugin and driven with the internal OpenSearch client — the same
 * calls its own routes make, with no API key to provision. Email goes out
 * through ITS SMTP settings (Case Management › Settings › Email), so the SOC
 * configures one mail relay for the whole platform.
 */
import * as fs from 'fs';
import * as path from 'path';
import * as http from 'http';
import * as https from 'https';
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import type { AnalystSettings } from '../../common';

// ------------------------------------------------------------ HTTP

export interface HttpResult { status: number; json?: any; text: string }

export function httpRequest(url: string, opts: { headers?: Record<string, string>; timeoutMs?: number } = {}): Promise<HttpResult> {
  const u = new URL(url);
  const isHttps = u.protocol === 'https:';
  return new Promise((resolve, reject) => {
    const req = (isHttps ? https : http).request(
      {
        method: 'GET',
        hostname: u.hostname,
        port: u.port || (isHttps ? 443 : 80),
        path: `${u.pathname}${u.search}`,
        headers: { Accept: 'application/json', ...(opts.headers ?? {}) },
        timeout: opts.timeoutMs ?? 15000,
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
    req.end();
  });
}

// ------------------------------------------------------------ Case Management

export interface CaseRef { id: string; case_number?: string; reused?: boolean }
export interface LinkedAlert {
  alert_id: string; index: string; rule_id: number; rule_description: string; rule_level: number; rule_groups: string[];
  agent_id: string; agent_name: string; timestamp: string; manager_name?: string; full_log?: string;
}
export interface MailResult { ok: boolean; error?: string; accepted?: string[]; rejected?: string[] }

function load(file: string, name: string): { mod?: any; error?: string } {
  try {
    if (!fs.existsSync(file)) return { error: `${file} not found` };
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const mod = require(file)[name];
    return mod ? { mod } : { error: `${name} not exported by ${file}` };
  } catch (e: any) {
    return { error: e?.message ?? String(e) };
  }
}

export class CaseManagement {
  private readonly svc?: any;
  private readonly smtp?: any;
  private readonly settingsSvc?: any;
  private readonly loadError?: string;
  /** Per dedupe-tag chains: two incidents decided at once must not race "find open case → create". */
  private readonly locks = new Map<string, Promise<unknown>>();

  constructor(private readonly client: OpenSearchClient, caseServicePath: string, private readonly logger: Logger) {
    const dir = path.dirname(caseServicePath);
    const c = load(caseServicePath, 'CaseService');
    const m = load(path.join(dir, 'smtp_service.js'), 'SmtpService');
    const s = load(path.join(dir, 'settings_service.js'), 'SettingsService');
    this.svc = c.mod;
    this.smtp = m.mod;
    this.settingsSvc = s.mod;
    this.loadError = c.error ?? m.error ?? s.error;
    if (this.loadError) this.logger.warn(`socblitzAnalyst: Case Management not fully available (${this.loadError}) — escalations go to review instead of cases/email`);
  }

  async exclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    const next = prev.catch(() => undefined).then(fn);
    this.locks.set(key, next);
    try { return await next; } finally { if (this.locks.get(key) === next) this.locks.delete(key); }
  }

  status(): { ok: boolean; error?: string } {
    return this.svc ? { ok: true } : { ok: false, error: `Case Management not loaded: ${this.loadError ?? 'not installed'}` };
  }

  private need() {
    if (!this.svc) throw new Error(`Case Management is not available on this dashboard (${this.loadError ?? 'not installed'})`);
  }

  async findOpenByTag(tag: string): Promise<CaseRef | undefined> {
    this.need();
    const r = await this.svc.listCases(this.client, { tags: tag, per_page: 20, page: 1 });
    const items: any[] = r?.cases ?? r?.items ?? r?.data ?? (Array.isArray(r) ? r : []);
    const open = items.find((c) => !['resolved', 'closed'].includes(c.status));
    return open ? { id: open.id, case_number: open.case_id } : undefined;
  }

  async create(payload: { title: string; description: string; severity: string; priority: string; category: string; tags: string[]; assignee?: string }, actor: string): Promise<CaseRef> {
    this.need();
    const c = await this.svc.createCase(this.client, { ...payload, assignee: payload.assignee || null }, actor);
    return { id: c.id, case_number: c.case_id };
  }

  async comment(id: string, content: string, actor: string): Promise<void> {
    this.need();
    const r = await this.svc.addComment(this.client, id, content, actor);
    if (!r) throw new Error(`Case ${id} not found`);
  }

  async observable(id: string, o: { type: string; value: string; description?: string }, actor: string): Promise<boolean> {
    this.need();
    const cur = await this.svc.getCase(this.client, id).catch(() => undefined);
    if ((cur?.observables ?? []).some((x: any) => x.type === o.type && String(x.value).toLowerCase() === o.value.toLowerCase())) return false;
    await this.svc.addObservable(this.client, id, { tlp: 'AMBER', is_ioc: true, ...o }, actor);
    return true;
  }

  async linkAlert(id: string, alert: LinkedAlert, actor: string): Promise<void> {
    this.need();
    await this.svc.linkAlert(this.client, id, alert, actor);
  }

  // ---------------------------------------------------------- mail

  async smtpStatus(): Promise<{ ok: boolean; error?: string }> {
    if (!this.smtp || !this.settingsSvc) return { ok: false, error: `Case Management mail service not loaded: ${this.loadError ?? 'not installed'}` };
    try {
      const s = (await this.settingsSvc.getSettings(this.client))?.smtp;
      if (!s?.enabled) return { ok: false, error: 'Email is off in Case Management › Settings › Email' };
      if (!s.host || !s.from_address) return { ok: false, error: 'SMTP host / sender not set in Case Management › Settings › Email' };
      return { ok: true };
    } catch (e: any) {
      return { ok: false, error: e?.message ?? String(e) };
    }
  }

  async send(message: { to: string[]; cc?: string[]; subject: string; text: string; html: string }): Promise<MailResult> {
    const st = await this.smtpStatus();
    if (!st.ok) return { ok: false, error: st.error };
    const smtp = (await this.settingsSvc.getSettings(this.client)).smtp;
    const to = [...new Set([...message.to, ...(message.cc ?? [])].map((x) => x.trim()).filter(Boolean))];
    const r = await this.smtp.send(
      { ...smtp, from_name: smtp.from_name && !/Case Management/i.test(smtp.from_name) ? smtp.from_name : 'SocBlitz SOC' },
      { to, headerTo: message.to.join(', '), subject: message.subject, text: message.text, html: message.html }
    );
    return { ok: !!r?.ok, error: r?.error, accepted: r?.accepted, rejected: r?.rejected };
  }
}

// ------------------------------------------------------------ threat intel

export interface IntelResult { checked: string[]; malicious: boolean; score: number; sources: Record<string, any>; summary: string }

export async function threatIntel(s: AnalystSettings, type: string, indicator: string): Promise<IntelResult> {
  const out: IntelResult = { checked: [], malicious: false, score: 0, sources: {}, summary: '' };
  const notes: string[] = [];
  if (type === 'ip' && s.abuseipdb_key) {
    const r = await httpRequest(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator)}&maxAgeInDays=90`, { headers: { Key: s.abuseipdb_key } });
    if (r.status === 200 && r.json?.data) {
      const d = r.json.data;
      out.checked.push('abuseipdb');
      out.sources.abuseipdb = { confidence: d.abuseConfidenceScore, reports: d.totalReports, isp: d.isp, usage: d.usageType, country: d.countryCode, tor: d.isTor, domain: d.domain };
      out.score = Math.max(out.score, Number(d.abuseConfidenceScore) || 0);
      if ((Number(d.abuseConfidenceScore) || 0) >= 75) out.malicious = true;
      notes.push(`AbuseIPDB ${d.abuseConfidenceScore}% (${d.totalReports} reports, ${d.usageType ?? 'unknown usage'}, ${d.isp ?? ''})`);
    } else notes.push(`AbuseIPDB HTTP ${r.status}`);
  }
  if (s.virustotal_key) {
    const id = type === 'url' ? Buffer.from(indicator).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_') : encodeURIComponent(indicator);
    const p = ({ ip: 'ip_addresses', domain: 'domains', url: 'urls', hash: 'files' } as Record<string, string>)[type] ?? 'ip_addresses';
    const r = await httpRequest(`https://www.virustotal.com/api/v3/${p}/${id}`, { headers: { 'x-apikey': s.virustotal_key } });
    if (r.status === 200) {
      const st = r.json?.data?.attributes?.last_analysis_stats ?? {};
      const mal = Number(st.malicious) || 0;
      const total = Object.values(st).reduce((a: number, b: any) => a + (Number(b) || 0), 0) as number;
      out.checked.push('virustotal');
      out.sources.virustotal = { malicious: mal, suspicious: st.suspicious, total, reputation: r.json?.data?.attributes?.reputation };
      out.score = Math.max(out.score, total ? Math.round((mal / total) * 100) : 0);
      if (mal >= 3) out.malicious = true;
      notes.push(`VirusTotal ${mal}/${total} engines`);
    } else notes.push(r.status === 404 ? 'VirusTotal: unknown indicator' : `VirusTotal HTTP ${r.status}`);
  }
  if (!notes.length) notes.push('no threat-intel API key configured (AI Analyst or Workflows settings) — no reputation data');
  out.summary = notes.join('; ');
  return out;
}
