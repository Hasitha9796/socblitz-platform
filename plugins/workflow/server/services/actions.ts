/*
 * Executors for every non-flow step type. Each returns a StepOutcome; the
 * executor (executor.ts) records it and handles branching.
 *
 * Containment steps resolve and validate everything first (agent, OS,
 * command, protected lists) so a SIMULATED result says exactly what live
 * mode would have done - then either stop there or execute.
 */
import * as crypto from 'crypto';
import type { Logger, OpenSearchClient } from '../../../../src/core/server';
import type { Run, Step, StepStatus, WorkflowSettings } from '../../common';
import { OBSERVABLE_TYPES } from '../../common';
import type { ForensicsContract, VrClientInfo } from '../types';
import type { ManagerApi, ManagerAgent } from './manager';
import { CaseBackend, sendSlack, sendTeams, sendWebhook, threatIntel } from './integrations';
import { inCidr, isIp, isPrivateIp, renderText } from './template';

export interface StepOutcome { status: StepStatus; output?: Record<string, any>; summary: string; error?: string }

export interface ExecEnv {
  client: OpenSearchClient;
  manager: ManagerApi;
  forensics?: ForensicsContract;
  cases: CaseBackend;
  settings: WorkflowSettings;
  alertsPattern: string;
  logger: Logger;
  run: Run;
  simulate: boolean;
  actor: string;
  agents(): Promise<ManagerAgent[]>;
  /** Block an IP on the manager itself (the API can't target agent 000): an event that rules 100420-100422 turn into a server-side firewall-drop. */
  managerBlock(ip: string, timeoutS: number, message: string): Promise<void>;
  /** Consume one live containment action from the hourly budget. */
  takeLiveBudget(): boolean;
  /** Send a {"socblitz_workflow":…} event to the manager (forced = even when forwarding is off). */
  audit(kind: string, message: string, extra?: Record<string, any>, force?: boolean): Promise<void>;
}

const UEBA_LATEST = 'wazuh-ueba-latest';
const UEBA_WATCHLIST = 'wazuh-ueba-watchlist';

const ok = (summary: string, output?: Record<string, any>): StepOutcome => ({ status: 'success', summary, output });
const skipped = (summary: string, output?: Record<string, any>): StepOutcome => ({ status: 'skipped', summary, output });
const fail = (error: string, output?: Record<string, any>): StepOutcome => ({ status: 'failed', summary: error, error, output });
const csv = (s: any): string[] => String(s ?? '').split(',').map((x) => x.trim()).filter(Boolean);
const WINDOW_MS: Record<string, number> = { '1h': 3600e3, '6h': 6 * 3600e3, '24h': 86400e3, '7d': 7 * 86400e3, '30d': 30 * 86400e3 };

// ------------------------------------------------------------ resolution

const MANAGER_AGENT: ManagerAgent = { id: '000', name: 'manager', ip: '127.0.0.1', status: 'active', os: { platform: 'linux', name: 'Wazuh manager' } };

async function resolveAgent(env: ExecEnv, ref: string): Promise<ManagerAgent> {
  const r = String(ref ?? '').trim();
  if (!r) throw new Error('No agent given (the alert has no agent.id?)');
  if (r === '000') return MANAGER_AGENT;
  const all = await env.agents();
  const a = all.find((x) => x.id === r || x.id === r.padStart(3, '0')) ?? all.find((x) => x.name.toLowerCase() === r.toLowerCase());
  if (!a) throw new Error(`Agent "${r}" is not enrolled`);
  return a;
}
const isWindows = (a: ManagerAgent) => /windows/i.test(`${a.os?.platform ?? ''} ${a.os?.name ?? ''}`);
const osFamily = (a: ManagerAgent) => (isWindows(a) ? 'windows' : /darwin|mac/i.test(`${a.os?.platform} ${a.os?.name}`) ? 'darwin' : 'linux');

function agentProtected(env: ExecEnv, a: ManagerAgent): boolean {
  const p = env.settings.protected_agents.map((x) => x.toLowerCase());
  return p.includes(a.id) || p.includes(a.name.toLowerCase());
}
function ipProtected(env: ExecEnv, ip: string): string | undefined {
  return env.settings.protected_ips.find((c) => inCidr(ip, c));
}
function accountProtected(env: ExecEnv, user: string): boolean {
  const bare = user.toLowerCase().replace(/^.*\\/, '').replace(/@.*$/, '');
  return env.settings.protected_accounts.some((p) => p.toLowerCase() === bare || p.toLowerCase() === user.toLowerCase());
}

async function vrClient(env: ExecEnv, a: ManagerAgent): Promise<VrClientInfo> {
  const f = env.forensics;
  if (!f || !f.velociraptor.isConfigured()) throw new Error('SocBlitz Digital Forensics is not installed or not configured on this dashboard');
  const agents = await f.wazuh.listAgents(env.client);
  const clients = await f.vql.searchClients('', 5000);
  const joined = f.wazuh.correlate(agents, clients);
  const hit = joined.find((e) => e.wazuh?.id === a.id && e.velociraptor) ?? joined.find((e) => e.hostname.toLowerCase() === a.name.toLowerCase() && e.velociraptor);
  if (!hit?.velociraptor) throw new Error(`${a.name} has no Digital Forensics client`);
  return hit.velociraptor;
}

// ------------------------------------------------------------ active response

/** Timed AR commands installed by tuning/workflow/install-workflow-ar.sh (name = base + timeout, as in ar.conf). */
const AR_BUCKETS = [600, 3600, 86400];
function arCommand(base: string, executable: string, timeout: number): string {
  if (!timeout || timeout <= 0) return `!${executable}`;
  const b = AR_BUCKETS.find((x) => x >= timeout) ?? AR_BUCKETS[AR_BUCKETS.length - 1];
  return `${base}${b}`;
}
/** Manager blocks go through rules 100420/100421/100422 (10 min / 1 h / 24 h). */
const managerBucket = (timeout: number) => AR_BUCKETS.find((x) => x >= (timeout || AR_BUCKETS[AR_BUCKETS.length - 1])) ?? AR_BUCKETS[AR_BUCKETS.length - 1];
const AR_HELP = 'Run `sudo tuning/workflow/install-workflow-ar.sh` on the manager to register the timed active-response commands.';

async function sendAr(env: ExecEnv, agentIds: string[], command: string, alertData: Record<string, any>, args: string[] = []): Promise<{ ok: string[]; failed: string[] }> {
  try {
    const r = await env.manager.request('PUT', `/active-response?agents_list=${agentIds.join(',')}`, { command, arguments: args, alert: { data: alertData } });
    const okIds: string[] = (r?.data?.affected_items ?? []).map(String);
    const failed: string[] = (r?.data?.failed_items ?? []).map((f: any) => `${(f.id ?? []).join(',')}: ${f.error?.message ?? 'failed'}`);
    if (!okIds.length && !failed.length) failed.push(`${agentIds.join(',')}: ${r?.message ?? 'not sent to any agent'}`);
    return { ok: okIds, failed };
  } catch (e: any) {
    const msg = e?.message ?? String(e);
    throw new Error(/1652|not one of the available|available commands/i.test(msg) ? `${msg} — ${AR_HELP}` : msg);
  }
}

// ------------------------------------------------------------ executors

type Exec = (step: Step, p: Record<string, any>, env: ExecEnv) => Promise<StepOutcome>;

const EXECUTORS: Partial<Record<Step['type'], Exec>> = {
  // ---------------------------------------------------------- enrich
  async 'enrich.alert_history'(_s, p, env) {
    const field = String(p.field ?? '').trim();
    const value = String(p.value ?? '').trim();
    if (!field || !value) return skipped('no value to look up', { count: 0 });
    const since = new Date(Date.now() - (WINDOW_MS[p.window] ?? WINDOW_MS['24h'])).toISOString();
    const r = await env.client.search({
      index: env.alertsPattern, size: 0, ignore_unavailable: true,
      body: {
        query: { bool: { filter: [{ range: { timestamp: { gte: since } } }, { bool: { should: [{ term: { [field]: value } }, { match_phrase: { [field]: value } }], minimum_should_match: 1 } }] } },
        aggs: {
          rules: { terms: { field: 'rule.description', size: 5 } },
          agents: { terms: { field: 'agent.name', size: 5 } },
          max_level: { max: { field: 'rule.level' } },
          first: { min: { field: 'timestamp' } }, last: { max: { field: 'timestamp' } },
        },
      },
    } as any);
    const b: any = r.body;
    const count = b?.hits?.total?.value ?? 0;
    const out = {
      count,
      max_level: b?.aggregations?.max_level?.value ?? 0,
      rules: (b?.aggregations?.rules?.buckets ?? []).map((x: any) => `${x.key} (${x.doc_count})`),
      agents: (b?.aggregations?.agents?.buckets ?? []).map((x: any) => x.key),
      first_seen: b?.aggregations?.first?.value_as_string, last_seen: b?.aggregations?.last?.value_as_string,
    };
    return ok(`${value}: ${count} alerts in ${p.window ?? '24h'}${out.agents.length ? ` on ${out.agents.join(', ')}` : ''}, max level ${out.max_level}`, out);
  },

  async 'enrich.ueba'(_s, p, env) {
    const type = String(p.entity_type ?? 'ip');
    const entity = String(p.entity ?? '').trim();
    if (!entity) return skipped('no entity', { found: false });
    let doc: any;
    for (const id of [`${type}:${entity}`, `${type}:${entity.toLowerCase()}`]) {
      try { doc = (await env.client.get({ index: UEBA_LATEST, id })).body?._source; } catch { doc = undefined; }
      if (doc) break;
    }
    if (!doc) return ok(`${type} ${entity}: no UEBA profile yet`, { found: false, score: 0, band: 'none', watchlisted: false });
    const out = { found: true, score: Math.round(doc.score ?? 0), band: doc.band ?? 'low', watchlisted: !!doc.watchlisted, alerts: doc.alerts ?? 0, alerts_24h: doc.alerts_24h ?? 0, tactics: doc.tactics ?? [], countries: doc.countries ?? [] };
    return ok(`${type} ${entity}: risk ${out.score}/100 (${out.band})${out.watchlisted ? ', watchlisted' : ''}`, out);
  },

  async 'enrich.agent'(_s, p, env) {
    const a = await resolveAgent(env, p.agent);
    let forensicsOnline = false;
    if (env.forensics?.velociraptor.isConfigured()) {
      try { forensicsOnline = (await vrClient(env, a)).online; } catch { forensicsOnline = false; }
    }
    const out = { id: a.id, name: a.name, ip: a.ip, status: a.status, os: a.os?.name ?? '', platform: osFamily(a), groups: a.group ?? [], forensics_online: forensicsOnline };
    return ok(`${a.name} (${out.os || out.platform}, ${a.ip}) ${a.status}${forensicsOnline ? ', forensics online' : ''}`, out);
  },

  async 'enrich.geoip'(_s, p, env) {
    const ip = String(p.ip ?? '').trim();
    if (!isIp(ip)) return skipped(`"${ip}" is not an IP`, { found: false });
    if (isPrivateIp(ip)) return ok(`${ip} is a private address`, { found: false, country: 'private network', country_code: '--', private: true });
    const fromAlert = env.run.alert?.data?.geo && env.run.alert?.data?.srcip === ip ? env.run.alert.data : undefined;
    let d: any = fromAlert;
    if (!d) {
      const r = await env.client.search({
        index: env.alertsPattern, size: 1, ignore_unavailable: true,
        body: { query: { bool: { filter: [{ term: { 'data.srcip': ip } }, { exists: { field: 'data.geo.country_iso_code' } }] } }, sort: [{ timestamp: 'desc' }], _source: ['data.geo', 'data.as', 'rule.id'] },
      } as any);
      d = (r.body as any)?.hits?.hits?.[0]?._source?.data;
    }
    if (!d?.geo) return ok(`${ip}: no GeoIP record yet`, { found: false });
    const flags: string[] = Array.isArray(d.geo.flags) ? d.geo.flags : String(d.geo.flags ?? '').split(/[,\s]+/).filter(Boolean);
    const out = {
      found: true, country: d.geo.country_name, country_code: d.geo.country_iso_code, city: d.geo.city_name,
      asn: d.as?.number, org: d.as?.organization?.name, flags,
      blocked_country: flags.includes('blocked_country') || flags.includes('blocked'), hosting: flags.includes('hosting') || flags.includes('anonymizer'),
    };
    return ok(`${ip}: ${out.country ?? '?'}${out.city ? `, ${out.city}` : ''} — AS${out.asn ?? '?'} ${out.org ?? ''}`, out);
  },

  async 'enrich.threat_intel'(_s, p, env) {
    const r = await threatIntel(env.settings, String(p.indicator_type ?? 'ip'), String(p.indicator ?? '').trim());
    return r.checked.length ? ok(`${p.indicator}: ${r.summary}${r.malicious ? ' — MALICIOUS' : ''}`, r as any) : skipped(r.summary, r as any);
  },

  // ---------------------------------------------------------- contain
  async 'contain.block_ip'(_s, p, env) {
    const ip = String(p.ip ?? '').trim();
    if (!isIp(ip)) return fail(`"${ip || '(empty)'}" is not an IP address`);
    const prot = ipProtected(env, ip);
    if (prot) return skipped(`${ip} is protected (${prot}) — never blocked`, { ip });
    let targets: ManagerAgent[];
    if (p.scope === 'all') targets = (await env.agents()).filter((a) => a.status === 'active');
    else if (p.scope === 'agents') targets = await Promise.all(csv(p.agents).map((x) => resolveAgent(env, x)));
    else targets = [await resolveAgent(env, env.run.alert?.agent?.id)];
    // Protected agents are about isolation / account changes; an IP block on them is
    // fine (it is how an internet-facing server is defended) - protected IPs guard the IP side.
    if (!targets.length) return skipped('no active agents to block on', { ip });
    const timeout = Number(p.timeout_s) || 0;
    const plan = targets.map((a) => ({
      a,
      cmd: a.id === '000' ? `manager-relay${managerBucket(timeout)}` : isWindows(a) ? arCommand('netsh', 'netsh.exe', timeout) : arCommand('firewall-drop', 'firewall-drop', timeout),
    }));
    const where = plan.map((x) => `${x.a.name} (${x.cmd})`).join(', ');
    const out = { ip, agents: plan.map((x) => x.a.name).join(', '), commands: plan.map((x) => x.cmd), status: env.simulate ? 'simulated' : 'pending' };
    if (env.simulate) return { status: 'simulated', summary: `Would block ${ip} on ${where}`, output: out };
    if (!env.takeLiveBudget()) return fail('Hourly live-action budget exhausted — not executed', out);
    const done: string[] = [];
    const errs: string[] = [];
    if (plan.some((x) => x.a.id === '000')) {
      try {
        await env.managerBlock(ip, managerBucket(timeout), `Workflow ${env.run.workflow_name} blocked ${ip} on the manager`);
        done.push('000');
      } catch (e: any) { errs.push(`manager: ${e?.message ?? e}`); }
    }
    for (const cmd of [...new Set(plan.filter((x) => x.a.id !== '000').map((x) => x.cmd))]) {
      const ids = plan.filter((x) => x.cmd === cmd).map((x) => x.a.id);
      const r = await sendAr(env, ids, cmd, { srcip: ip });
      done.push(...r.ok);
      errs.push(...r.failed);
    }
    out.status = errs.length ? (done.length ? 'partial' : 'failed') : 'blocked';
    await env.audit('containment', `Blocked ${ip} on ${where}`, { action: 'block_ip', ip });
    if (!done.length) return fail(`Block failed: ${errs.join('; ')}`, out);
    return { status: 'success', summary: `Blocked ${ip} on ${done.length} agent(s)${timeout ? ` for ${Math.round(timeout / 60)} min` : ''}${errs.length ? `; failed: ${errs.join('; ')}` : ''}`, output: out };
  },

  async 'contain.disable_account'(_s, p, env) {
    const user = String(p.user ?? '').trim();
    if (!user) return fail('No user given');
    if (accountProtected(env, user)) return skipped(`${user} is a protected account — never disabled`, { status: 'protected' });
    const a = await resolveAgent(env, p.agent);
    if (agentProtected(env, a)) return skipped(`${a.name} is a protected agent`, { status: 'protected' });
    if (isWindows(a)) return skipped(`disable-account is Linux-only; ${a.name} is Windows (disable ${user} in AD / Entra ID)`, { status: 'unsupported' });
    const cmd = arCommand('disable-account', 'disable-account', Number(p.timeout_s) || 0);
    const out = { user, agent: a.name, command: cmd, status: env.simulate ? 'simulated' : 'pending' };
    if (env.simulate) return { status: 'simulated', summary: `Would disable ${user} on ${a.name} (${cmd})`, output: out };
    if (!env.takeLiveBudget()) return fail('Hourly live-action budget exhausted — not executed', out);
    const r = await sendAr(env, [a.id], cmd, { dstuser: user });
    out.status = r.ok.length ? 'disabled' : 'failed';
    await env.audit('containment', `Disabled account ${user} on ${a.name}`, { action: 'disable_account', user });
    return r.ok.length ? { status: 'success', summary: `Disabled ${user} on ${a.name}`, output: out } : fail(`disable-account failed: ${r.failed.join('; ')}`, out);
  },

  async 'contain.isolate_host'(_s, p, env) { return quarantine(p, env, true); },
  async 'contain.release_host'(_s, p, env) { return quarantine(p, env, false); },

  async 'contain.collect_triage'(_s, p, env) {
    const a = await resolveAgent(env, p.agent);
    const fam = osFamily(a);
    const PRESETS: Record<string, Record<string, string[]>> = {
      triage: { windows: ['Windows.System.Pslist', 'Windows.Network.Netstat', 'Windows.Sys.Users'], linux: ['Linux.Sys.Pslist', 'Linux.Network.Netstat', 'Linux.Sys.Users'], darwin: ['Generic.System.Pstree', 'Generic.Client.Info'] },
      persistence: { windows: ['Windows.Sys.StartupItems', 'Windows.System.Services', 'Windows.System.TaskScheduler'], linux: ['Linux.Sys.Crontab', 'Linux.Sys.Services'], darwin: ['MacOS.Sys.Autoruns'] },
    };
    const artifacts = p.preset === 'custom' ? csv(p.artifacts) : PRESETS[p.preset]?.[fam] ?? PRESETS.triage[fam];
    if (!artifacts.length) return fail('No artifacts selected');
    const c = await vrClient(env, a);
    const out: Record<string, any> = { client_id: c.client_id, artifacts, status: env.simulate ? 'simulated' : 'pending' };
    if (env.simulate) return { status: 'simulated', summary: `Would collect ${artifacts.join(', ')} from ${a.name} (${c.client_id}${c.online ? '' : ', offline'})`, output: out };
    const { flow_id } = await env.forensics!.vql.collect(c.client_id, artifacts, {}, { urgent: true, timeout: 600 });
    out.flow_id = flow_id;
    out.status = 'collecting';
    return ok(`Collecting ${artifacts.length} artifact(s) from ${a.name} — flow ${flow_id}${c.online ? '' : ' (queued: client offline)'}`, out);
  },

  async 'contain.active_response'(_s, p, env) {
    const a = await resolveAgent(env, p.agent);
    if (agentProtected(env, a)) return skipped(`${a.name} is a protected agent`);
    const raw = String(p.command ?? '').trim();
    if (!/^!?[A-Za-z0-9._-]+$/.test(raw)) return fail(`Invalid command "${raw}"`);
    const timeout = Number(p.timeout_s) || 0;
    const cmd = raw.startsWith('!') || /\d$/.test(raw) ? raw : arCommand(raw, raw, timeout);
    const srcip = String(p.srcip ?? '').trim();
    if (srcip && isIp(srcip) && ipProtected(env, srcip)) return skipped(`${srcip} is protected`);
    if (env.simulate) return { status: 'simulated', summary: `Would run ${cmd} on ${a.name}${srcip ? ` for ${srcip}` : ''}`, output: { command: cmd, agent: a.name } };
    if (!env.takeLiveBudget()) return fail('Hourly live-action budget exhausted — not executed');
    const r = await sendAr(env, [a.id], cmd, srcip ? { srcip } : {});
    await env.audit('containment', `Active response ${cmd} on ${a.name}`, { action: 'active_response', command: cmd });
    return r.ok.length ? ok(`Ran ${cmd} on ${a.name}`, { command: cmd, agent: a.name }) : fail(`${cmd} failed: ${r.failed.join('; ')}`);
  },

  // ---------------------------------------------------------- case
  async 'case.create'(_s, p, env) {
    const tags = csv(p.tags);
    const key = String(p.dedupe_key ?? '').trim();
    const dedupeTag = key && !/^[:\s]*$/.test(key) ? `wf-${crypto.createHash('sha1').update(`${env.run.workflow_id}|${key}`).digest('hex').slice(0, 12)}` : undefined;
    const create = async (): Promise<StepOutcome> => {
      if (dedupeTag) {
        const existing = await env.cases.findOpenByTag(env.settings, dedupeTag);
        if (existing) {
          await env.cases.comment(env.settings, existing.id, `Workflow "${env.run.workflow_name}" — new alert: ${env.run.alert?.rule?.description ?? ''} (rule ${env.run.alert?.rule?.id}, level ${env.run.alert?.rule?.level}, ${env.run.alert?.timestamp ?? ''}).`, env.actor);
          await linkAlert(env, existing.id);
          env.run.case = { id: existing.id, case_number: existing.case_number };
          return ok(`Updated open case ${existing.case_number} (same ${key})`, { id: existing.id, case_number: existing.case_number, deduplicated: true });
        }
        tags.push(dedupeTag);
      }
      const c = await env.cases.create(env.settings, {
        title: String(p.title ?? '').slice(0, 250), description: String(p.description ?? '').slice(0, 20000),
        severity: p.severity, priority: p.priority, category: p.category, tags: [...new Set(tags)], assignee: p.assignee || null,
      }, env.actor);
      await linkAlert(env, c.id);
      env.run.case = { id: c.id, case_number: c.case_number };
      return ok(`Opened case ${c.case_number} (${p.priority}, ${p.severity})`, { id: c.id, case_number: c.case_number, deduplicated: false });
    };
    return dedupeTag ? env.cases.exclusive(dedupeTag, create) : create();
  },

  async 'case.comment'(_s, p, env) {
    const id = String(p.case_id || env.run.case?.id || '');
    if (!id) return skipped('no case in this run');
    await env.cases.comment(env.settings, id, String(p.content ?? ''), env.actor);
    return ok(`Commented on ${env.run.case?.id === id ? env.run.case?.case_number ?? id : id}`);
  },

  async 'case.observables'(_s, p, env) {
    const id = String(p.case_id || env.run.case?.id || '');
    if (!id) return skipped('no case in this run', { added: 0 });
    const lines = String(p.items ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
    let added = 0;
    let already = 0;
    const seen = new Set<string>();
    for (const line of lines) {
      const i = line.indexOf(':');
      if (i < 1) continue;
      const type = line.slice(0, i).trim().toLowerCase();
      const value = line.slice(i + 1).trim();
      if (!value || value === 'none' || value === '-' || seen.has(`${type}|${value}`)) continue;
      seen.add(`${type}|${value}`);
      if (await env.cases.observable(env.settings, id, { type: OBSERVABLE_TYPES.includes(type) ? type : 'other', value, description: `from workflow ${env.run.workflow_name}`, is_ioc: p.is_ioc !== false }, env.actor)) added++;
      else already++;
    }
    const note = already ? ` (${already} already on the case)` : '';
    return added ? ok(`Added ${added} observable(s)${note}`, { added }) : skipped(already ? `all ${already} observable(s) already on the case` : 'no non-empty observables', { added: 0 });
  },

  async 'case.status'(_s, p, env) {
    const id = String(p.case_id || env.run.case?.id || '');
    if (!id) return skipped('no case in this run');
    const r = await env.cases.status_(env.settings, id, String(p.status), env.actor);
    if (r.result === 'unchanged') return ok(`Case already ${p.status}`, { status: p.status });
    if (r.result === 'refused') return skipped(`Case stays ${r.from}: ${r.error ?? 'transition not allowed'}`, { status: r.from });
    return ok(`Case ${r.from ?? ''} → ${p.status}`, { status: p.status });
  },

  // ---------------------------------------------------------- notify
  async 'notify.slack'(_s, p, env) {
    const url = String(p.url || env.settings.slack_webhook || '');
    if (!url) return skipped('no Slack webhook configured (Settings)', { message: p.message });
    await sendSlack(url, String(p.message ?? ''));
    return ok('Posted to Slack', { message: p.message });
  },
  async 'notify.teams'(_s, p, env) {
    const url = String(p.url || env.settings.teams_webhook || '');
    if (!url) return skipped('no Teams webhook configured (Settings)', { message: p.message });
    await sendTeams(url, String(p.title ?? ''), String(p.message ?? ''));
    return ok('Posted to Teams', { message: p.message });
  },
  async 'notify.webhook'(_s, p, env) {
    const url = String(p.url ?? '').trim();
    if (!/^https?:\/\//.test(url)) return fail('Webhook URL must start with http(s)://');
    const status = await sendWebhook(url, String(p.body ?? ''), p.header);
    return ok(`POST ${new URL(url).host} → ${status}`, { status });
  },
  async 'ueba.watchlist'(_s, p, env) {
    const type = String(p.entity_type ?? 'ip');
    const entity = String(p.entity ?? '').trim();
    if (!entity) return skipped('no entity');
    const id = crypto.createHash('sha1').update(`${type}:${entity.toLowerCase()}`).digest('hex').slice(0, 16);
    try {
      const r = await env.client.search({ index: UEBA_WATCHLIST, size: 1, ignore_unavailable: true, body: { query: { bool: { filter: [{ term: { entity_type: type } }, { term: { entity: entity.toLowerCase() } }] } } } } as any);
      if ((r.body as any)?.hits?.hits?.length) return ok(`${type} ${entity} already on the watchlist`);
    } catch { /* index may not exist yet */ }
    await env.client.index({ index: UEBA_WATCHLIST, id, refresh: true, body: { id, entity_type: type, entity: entity.toLowerCase(), note: String(p.note ?? ''), added_by: `workflow:${env.run.workflow_name}`, added_at: new Date().toISOString() } } as any);
    return ok(`Watchlisted ${type} ${entity}`);
  },
  async 'wazuh.event'(_s, p, env) {
    // a test must not put a real incident into the SOC's alert stream
    if (env.run.trigger.kind === 'test') return { status: 'simulated', summary: `Would raise a Wazuh "${p.kind}" alert: ${p.message}` };
    await env.audit(String(p.kind ?? 'incident'), String(p.message ?? ''), { level_hint: p.level_hint }, true);
    return ok(`Sent "${p.kind}" event to the manager`);
  },
};

async function quarantine(p: Record<string, any>, env: ExecEnv, enable: boolean): Promise<StepOutcome> {
  const a = await resolveAgent(env, p.agent);
  if (agentProtected(env, a)) return skipped(`${a.name} is a protected agent — never isolated`, { status: 'protected' });
  const byOs: Record<string, string> = { windows: 'Windows.Remediation.Quarantine', linux: 'Linux.Remediation.Quarantine', darwin: 'MacOS.Remediation.Quarantine' };
  const artifact = byOs[osFamily(a)];
  const c = await vrClient(env, a);
  const verb = enable ? 'isolate' : 'release';
  const out: Record<string, any> = { client_id: c.client_id, status: env.simulate ? 'simulated' : 'pending' };
  if (env.simulate) return { status: 'simulated', summary: `Would ${verb} ${a.name} via ${artifact} (${c.client_id}${c.online ? '' : ', offline'})`, output: out };
  if (!env.takeLiveBudget()) return fail('Hourly live-action budget exhausted — not executed', out);
  const params: Record<string, string> = {};
  if (!enable) params.RemovePolicy = 'Y';
  if (enable && p.message) params.MessageBox = String(p.message);
  const { flow_id } = await env.forensics!.vql.collect(c.client_id, [artifact], params, { urgent: true, timeout: 300 });
  out.flow_id = flow_id;
  out.status = enable ? 'isolated' : 'released';
  await env.audit('containment', `${enable ? 'Isolated' : 'Released'} ${a.name} (Digital Forensics flow ${flow_id})`, { action: verb });
  return ok(`${enable ? 'Isolating' : 'Releasing'} ${a.name} — flow ${flow_id}${c.online ? '' : ' (queued: client offline)'}`, out);
}

async function linkAlert(env: ExecEnv, caseId: string): Promise<void> {
  const al = env.run.alert;
  if (!al?.rule || !env.run.trigger.alert_id) return;
  try {
    await env.cases.linkAlert(caseId, {
      alert_id: env.run.trigger.alert_id, index: env.run.trigger.alert_index ?? '', rule_id: Number(al.rule.id) || 0, rule_description: al.rule.description ?? '',
      rule_level: Number(al.rule.level) || 0, rule_groups: al.rule.groups ?? [], agent_id: al.agent?.id ?? '', agent_name: al.agent?.name ?? '',
      timestamp: al.timestamp ?? '', manager_name: al.manager?.name, full_log: al.full_log,
    }, env.actor);
  } catch (e: any) {
    env.logger.debug(`socblitzWorkflow: link alert to case failed: ${e?.message ?? e}`);
  }
}

export async function executeAction(step: Step, params: Record<string, any>, env: ExecEnv): Promise<StepOutcome> {
  const exec = EXECUTORS[step.type];
  if (!exec) return fail(`No executor for ${step.type}`);
  try {
    return await exec(step, params, env);
  } catch (e: any) {
    return fail(e?.message ?? String(e));
  }
}

export { renderText };
