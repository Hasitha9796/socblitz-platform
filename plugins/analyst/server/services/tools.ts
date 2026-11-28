/*
 * The analyst's investigation tools. Every one is READ-ONLY: the model can
 * look at alerts, agents, UEBA, GeoIP, threat intel and past decisions, and
 * its only way to change anything is the verdict it submits — the engine
 * decides what that verdict is allowed to do (engine.ts › act).
 */
import type { OpenSearchClient } from '../../../../src/core/server';
import type { AnalystSettings, Client, Incident } from '../../common';
import { CASE_CATEGORIES, SEVERITIES } from '../../common';
import { threatIntel } from './integrations';
import type { ManagerAgent } from './manager';
import { INDEX } from './store';

export interface ToolEnv {
  client: OpenSearchClient;
  settings: AnalystSettings;
  alertsPattern: string;
  incident: Incident;
  agents(): Promise<ManagerAgent[]>;
  clientOf(agent: { id?: string; name?: string; group?: string[] }): Promise<Client | undefined>;
}

const WINDOW: Record<string, string> = { '1h': 'now-1h', '24h': 'now-24h', '7d': 'now-7d', '30d': 'now-30d' };
const MAX_OUT = 7000;

/** Tool output as the model sees it: compact JSON, capped. */
export const render = (v: unknown): string => {
  const s = typeof v === 'string' ? v : JSON.stringify(v);
  return s.length > MAX_OUT ? `${s.slice(0, MAX_OUT)}… [truncated ${s.length - MAX_OUT} chars]` : s;
};

const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$/i;
const PRIVATE_RE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|fc|fd|fe80)/i;

/** The few alert fields worth showing the model for a list of alerts. */
export function compactAlert(a: any): Record<string, any> {
  const d = a?.data ?? {};
  const w = d.win?.eventdata ?? {};
  const out: Record<string, any> = {
    ts: a?.timestamp, rule: `${a?.rule?.id} L${a?.rule?.level} ${a?.rule?.description ?? ''}`, agent: a?.agent?.name,
    srcip: d.srcip ?? w.ipAddress, dstip: d.dstip, user: d.dstuser ?? d.srcuser ?? w.targetUserName ?? w.subjectUserName,
    process: w.image ?? w.newProcessName ?? d.process?.name, cmd: w.commandLine, file: a?.syscheck?.path,
    country: d.geo?.country_name,
  };
  const log = a?.full_log ?? '';
  if (log) out.log = String(log).slice(0, 300);
  for (const k of Object.keys(out)) if (out[k] === undefined || out[k] === '' || out[k] === null) delete out[k];
  return out;
}

// ------------------------------------------------------------ definitions

const S = (description: string) => ({ type: 'string', description });
const obj = (properties: Record<string, any>) => ({ type: 'object', properties, required: Object.keys(properties), additionalProperties: false });
const windowProp = { type: 'string', enum: Object.keys(WINDOW), description: 'Look-back window.' };

export const TOOLS: any[] = [
  {
    name: 'search_alerts',
    description:
      'Search the Wazuh alerts index with a Lucene query (fields like rule.id, rule.groups, agent.name, data.srcip, data.dstuser, ' +
      'data.win.eventdata.targetUserName, data.win.eventdata.ipAddress, syscheck.path, full_log). Returns the total, the most common rules / agents / ' +
      'source IPs / users among the matches, and up to `size` newest alerts. Use "*" to match everything in the window.',
    input_schema: obj({ query: S('Lucene query string.'), window: windowProp, size: { type: 'integer', description: 'Alerts to return, 1-20.' } }),
    strict: true,
  },
  {
    name: 'agent_details',
    description: 'The endpoint behind an alert: OS, IP, status, Wazuh groups, which client owns it, and its most frequent alert rules over the last 7 days (its normal noise).',
    input_schema: obj({ agent: S('Agent id or name.') }),
    strict: true,
  },
  {
    name: 'ueba_profile',
    description: 'User and entity behaviour analytics risk profile: score 0-100, risk band, alert volume, tactics, countries seen, watchlist flag. No profile means the entity has little history.',
    input_schema: obj({ entity_type: { type: 'string', enum: ['ip', 'user', 'host'] }, entity: S('IP address, user name or host name.') }),
    strict: true,
  },
  {
    name: 'geoip',
    description: 'Geolocation, ASN / organisation and flags (blocked_country, hosting, anonymizer, travel anomaly) for a public IP, from the platform GeoIP enrichment.',
    input_schema: obj({ ip: S('IPv4 / IPv6 address.') }),
    strict: true,
  },
  {
    name: 'threat_intel',
    description: 'Reputation of an indicator from AbuseIPDB / VirusTotal (when keys are configured): abuse confidence, report count, ISP / usage type, AV detections.',
    input_schema: obj({ indicator_type: { type: 'string', enum: ['ip', 'domain', 'url', 'hash'] }, indicator: S('The indicator value.') }),
    strict: true,
  },
  {
    name: 'past_decisions',
    description:
      'Earlier incidents for the same rule (optionally narrowed to the same agent / entity) with the verdict reached and any correction made by a human analyst. ' +
      'Human corrections outrank AI verdicts — follow them unless the evidence now is clearly different.',
    input_schema: obj({ rule_id: S('Rule id.'), agent: S('Agent name, or "" for any.'), entity: S('IP or user, or "" for any.') }),
    strict: true,
  },
  {
    name: 'submit_verdict',
    description:
      'Submit your final triage decision. Call this exactly once, when the investigation is complete. The engine acts on it: false_positive / benign at high ' +
      'confidence are closed; true_positive / suspicious open a case and the client is emailed `client_summary` and `recommended_actions`.',
    input_schema: obj({
      classification: { type: 'string', enum: ['true_positive', 'suspicious', 'benign', 'false_positive'], description: 'true_positive = malicious or policy-violating activity happened; suspicious = could be malicious, needs a human or the client to confirm; benign = real activity that is expected / authorised; false_positive = the rule misfired.' },
      confidence: { type: 'number', description: 'Your confidence in the classification, 0.0 to 1.0. Calibrate: 0.9+ only when evidence is conclusive.' },
      severity: { type: 'string', enum: SEVERITIES, description: 'Impact if true: informational … critical.' },
      category: { type: 'string', enum: CASE_CATEGORIES as unknown as string[] },
      title: S('One line, max 100 chars, specific: what, where, who (e.g. "SSH brute force against AppServer2 from 117.156.168.201 (CN)").'),
      summary: S('What happened, technical, 2-5 sentences for the SOC.'),
      reasoning: S('Why this classification: the evidence you found for and against, citing tool results.'),
      client_summary: S('What happened and whether they are at risk, for the client: plain English, no rule ids or internal tool names, 2-4 sentences. "" for false_positive/benign.'),
      recommended_actions: { type: 'array', items: { type: 'string' }, description: 'Concrete actions for the client / SOC, most important first. [] when none.' },
      iocs: { type: 'array', items: obj({ type: { type: 'string', enum: ['ip', 'domain', 'url', 'hash_sha256', 'hash_md5', 'email', 'user_account', 'hostname', 'filename', 'process'] }, value: S('Indicator value.') }), description: 'Indicators worth recording on the case. [] when none.' },
      mitre: { type: 'array', items: { type: 'string' }, description: 'MITRE ATT&CK technique ids, e.g. T1110.001. [] when none.' },
      tuning_suggestion: S('For false_positive / benign: how a detection engineer could stop this firing (rule, exception, threshold). "" otherwise.'),
    }),
    strict: true,
  },
];

// ------------------------------------------------------------ investigation tools (stage 2)

const SIGNIFICANCE = ['context', 'initial_access', 'execution', 'persistence', 'privilege', 'lateral', 'exfiltration', 'impact', 'defense_evasion', 'discovery', 'other'];

const INVESTIGATION_ONLY: any[] = [
  {
    name: 'host_timeline',
    description:
      'Every alert on one endpoint between two times, oldest first (up to 60), with the rule mix. Use it to reconstruct what happened before and after the ' +
      'incident: initial access, what ran next, persistence, outbound connections. Times are ISO-8601; "" means "incident start - 2 h" / "now".',
    input_schema: obj({ agent: S('Agent id or name.'), from: S('ISO-8601 start, or "".'), to: S('ISO-8601 end, or "".'), min_level: { type: 'integer', description: 'Lowest rule level to include, 0-15 (3 = everything meaningful).' } }),
    strict: true,
  },
  {
    name: 'entity_spread',
    description:
      'Which OTHER endpoints saw the same indicator (lateral movement / blast radius): for an IP, user, file hash or process image, the agents it appears on, ' +
      'first / last seen and the top rules per agent. Only endpoints of the same client are returned.',
    input_schema: obj({ entity_type: { type: 'string', enum: ['ip', 'user', 'hash', 'process'] }, value: S('The indicator.'), window: windowProp }),
    strict: true,
  },
  {
    name: 'process_tree',
    description:
      'Sysmon process lineage on a Windows endpoint: given a process GUID or image path from an alert, returns its parent chain, child processes, network ' +
      'connections and files it created (Sysmon events 1 / 3 / 11). Returns found=false on hosts without Sysmon.',
    input_schema: obj({ agent: S('Agent id or name.'), process: S('Sysmon processGuid ({…}) or image path / file name.'), window: windowProp }),
    strict: true,
  },
  {
    name: 'host_vulnerabilities',
    description: 'Open critical / high vulnerabilities on an endpoint (vulnerability detector), most severe first. Use it when the question is "how did they get in" or "what else is exposed".',
    input_schema: obj({ agent: S('Agent id or name.') }),
    strict: true,
  },
  {
    name: 'auth_activity',
    description: 'Authentication history of a user or source IP: failures vs successes per endpoint and the latest successful logons — the key question after any brute force or credential alert.',
    input_schema: obj({ entity_type: { type: 'string', enum: ['ip', 'user'] }, value: S('IP address or user name.'), window: windowProp }),
    strict: true,
  },
  {
    name: 'submit_investigation',
    description:
      'Submit the investigation report and your containment proposal. Call exactly once, at the end. Every response action is reviewed by a person before it ' +
      'runs (only low-risk ones may run automatically); propose only what the evidence justifies, and nothing when the attack was unsuccessful and is over.',
    input_schema: obj({
      narrative: S('What happened end to end, in order, for the SOC: 4-10 sentences citing evidence.'),
      root_cause: S('How the attacker got in / why the detection fired. "unknown" if not established.'),
      impact: S('What is affected: hosts, accounts, data. "none observed" if nothing.'),
      attack_status: { type: 'string', enum: ['ongoing', 'contained', 'unsuccessful', 'unknown'] },
      confidence: { type: 'number', description: 'Confidence in the narrative, 0.0-1.0.' },
      timeline: {
        type: 'array', description: 'Key events, oldest first, max 25. Only events you saw in tool results.',
        items: obj({ ts: S('ISO-8601 timestamp from the evidence.'), host: S('Agent name.'), event: S('What happened, one line.'), significance: { type: 'string', enum: SIGNIFICANCE } }),
      },
      scope_hosts: { type: 'array', items: { type: 'string' }, description: 'Agent names involved.' },
      scope_users: { type: 'array', items: { type: 'string' }, description: 'Accounts involved.' },
      scope_ips: { type: 'array', items: { type: 'string' }, description: 'IPs involved (attacker and internal).' },
      mitre: { type: 'array', items: { type: 'string' }, description: 'ATT&CK technique ids observed.' },
      open_questions: { type: 'array', items: { type: 'string' }, description: 'What a human should still check. [] if none.' },
      response_plan: {
        type: 'array', description: 'Containment actions, most urgent first, max 6. [] when none is warranted.',
        items: obj({
          action: { type: 'string', enum: ['block_ip', 'disable_account', 'isolate_host', 'collect_triage'], description: 'block_ip: block an external attacker IP on the targeted endpoint. disable_account: lock a compromised Linux account. isolate_host: cut a compromised endpoint off the network (disruptive). collect_triage: collect live forensic evidence (processes, connections, users) — non-disruptive.' },
          ip: S('block_ip: the IP. "" otherwise.'),
          user: S('disable_account: the account. "" otherwise.'),
          agent: S('The endpoint (agent name) the action runs on.'),
          duration_minutes: { type: 'integer', description: 'block_ip / disable_account: undo after N minutes (60, 1440…); 0 = permanent. 0 for other actions.' },
          reason: S('Why, citing the evidence — shown to the approving analyst.'),
          risk: { type: 'string', enum: ['low', 'medium', 'high'], description: 'Business disruption if wrong. block of an external attacker IP = low; evidence collection = low; disabling a user = medium; isolating a server = high.' },
        }),
      },
    }),
    strict: true,
  },
];

export const INVESTIGATION_TOOLS: any[] = [...TOOLS.filter((t) => t.name !== 'submit_verdict'), ...INVESTIGATION_ONLY];

const ENTITY_FIELDS: Record<string, string[]> = {
  ip: ['data.srcip', 'data.dstip', 'data.win.eventdata.ipAddress', 'data.win.eventdata.sourceIp', 'data.win.eventdata.destinationIp', 'agent.ip'],
  user: ['data.dstuser', 'data.srcuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName', 'data.win.eventdata.user'],
  hash: ['data.win.eventdata.hashes', 'syscheck.sha256_after', 'syscheck.md5_after', 'syscheck.sha1_after'],
  process: ['data.win.eventdata.image', 'data.win.eventdata.parentImage', 'data.win.eventdata.newProcessName'],
};

/** Should-clause matching a value in any of the fields (exact keyword, else phrase / wildcard on text). */
function anyField(fields: string[], value: string, partial = false): any {
  const v = value.trim();
  const should: any[] = [];
  for (const f of fields) {
    should.push({ term: { [f]: v } });
    if (partial) should.push({ wildcard: { [f]: { value: `*${v.replace(/[*?\\]/g, '')}*`, case_insensitive: true } } });
  }
  return { bool: { should, minimum_should_match: 1 } };
}

async function resolveAgentRef(env: ToolEnv, ref: string) {
  const r = String(ref ?? '').trim();
  if (r === '000' || /^manager$/i.test(r)) return { id: '000', name: env.incident.agent.id === '000' ? env.incident.agent.name : 'manager' };
  const all = await env.agents();
  const a = all.find((x) => x.id === r || x.id === r.padStart(3, '0')) ?? all.find((x) => x.name.toLowerCase() === r.toLowerCase());
  return a ? { id: a.id, name: a.name, group: a.group } : undefined;
}

/** Tenant isolation: an investigation never reads another client's endpoints. */
async function sameClient(env: ToolEnv, agent: { id: string; name: string; group?: string[] }): Promise<boolean> {
  if (agent.id === env.incident.agent.id) return true;
  const mine = env.incident.client;
  const theirs = (await env.clientOf(agent))?.name;
  return (mine ?? undefined) === (theirs ?? undefined);
}

const INVESTIGATION_EXEC: Record<string, Exec> = {
  async host_timeline(i, env) {
    const a = await resolveAgentRef(env, i.agent);
    if (!a) return { error: `agent "${i.agent}" is not enrolled` };
    if (!(await sameClient(env, a))) return { error: `${a.name} belongs to a different client — not available to this investigation` };
    const from = String(i.from || '') || new Date(Date.parse(env.incident.first_seen) - 2 * 3600e3).toISOString();
    const to = String(i.to || '') || 'now';
    const r = await env.client.search({
      index: env.alertsPattern, size: 60, ignore_unavailable: true, track_total_hits: true,
      body: {
        query: { bool: { filter: [{ term: { 'agent.id': a.id } }, { range: { timestamp: { gte: from, lte: to } } }, { range: { 'rule.level': { gte: Math.max(0, Math.min(15, Number(i.min_level) || 3)) } } }], must_not: [{ exists: { field: 'data.socblitz_analyst' } }] } },
        sort: [{ timestamp: 'asc' }],
        aggs: { rules: { terms: { field: 'rule.id', size: 12 }, aggs: { d: { terms: { field: 'rule.description', size: 1 } } } } },
      },
    } as any);
    const b: any = r.body;
    return {
      agent: a.name, from, to, total: b?.hits?.total?.value ?? 0,
      rules: (b?.aggregations?.rules?.buckets ?? []).map((x: any) => `${x.key} ${x.d?.buckets?.[0]?.key ?? ''} (${x.doc_count})`),
      events: (b?.hits?.hits ?? []).map((h: any) => compactAlert(h._source)),
    };
  },

  async entity_spread(i, env) {
    const type = String(i.entity_type ?? 'ip');
    const value = String(i.value ?? '').trim();
    if (!value) return { error: 'no value' };
    const r = await env.client.search({
      index: env.alertsPattern, size: 0, ignore_unavailable: true,
      body: {
        query: { bool: { filter: [{ range: { timestamp: { gte: WINDOW[i.window] ?? 'now-7d' } } }, anyField(ENTITY_FIELDS[type] ?? ENTITY_FIELDS.ip, value, type === 'hash' || type === 'process')] } },
        aggs: {
          agents: {
            terms: { field: 'agent.id', size: 30 },
            aggs: { name: { terms: { field: 'agent.name', size: 1 } }, first: { min: { field: 'timestamp' } }, last: { max: { field: 'timestamp' } }, rules: { terms: { field: 'rule.description', size: 3 } }, max: { max: { field: 'rule.level' } } },
          },
        },
      },
    } as any);
    const rows: any[] = [];
    let hidden = 0;
    for (const x of (r.body as any)?.aggregations?.agents?.buckets ?? []) {
      const ag = { id: String(x.key), name: String(x.name?.buckets?.[0]?.key ?? x.key) };
      if (!(await sameClient(env, ag))) { hidden++; continue; }
      rows.push({
        agent: ag.name, id: ag.id, alerts: x.doc_count, max_level: x.max?.value, first: x.first?.value_as_string, last: x.last?.value_as_string,
        rules: (x.rules?.buckets ?? []).map((y: any) => `${y.key} (${y.doc_count})`),
      });
    }
    return { indicator: `${type} ${value}`, endpoints: rows.length, agents: rows, ...(hidden ? { note: `also seen on ${hidden} endpoint(s) of other clients (not shown)` } : {}) };
  },

  async process_tree(i, env) {
    const a = await resolveAgentRef(env, i.agent);
    if (!a) return { error: `agent "${i.agent}" is not enrolled` };
    if (!(await sameClient(env, a))) return { error: `${a.name} belongs to a different client` };
    const ref = String(i.process ?? '').trim();
    if (!ref) return { error: 'no process given' };
    const since = WINDOW[i.window] ?? 'now-24h';
    const base = [{ term: { 'agent.id': a.id } }, { range: { timestamp: { gte: since } } }];
    const isGuid = /^\{?[0-9a-f-]{36}\}?$/i.test(ref);
    const ev = (h: any) => {
      const w = h._source?.data?.win?.eventdata ?? {};
      const out: Record<string, any> = { ts: h._source?.timestamp, event: h._source?.data?.win?.system?.eventID, image: w.image, cmd: w.commandLine ? String(w.commandLine).slice(0, 400) : undefined, user: w.user, guid: w.processGuid, parent: w.parentImage, parent_guid: w.parentProcessGuid, dst: w.destinationIp ? `${w.destinationIp}:${w.destinationPort}` : undefined, file: w.targetFilename, hashes: w.hashes };
      for (const k of Object.keys(out)) if (out[k] === undefined || out[k] === '') delete out[k];
      return out;
    };
    const q = async (filter: any[], size = 20) => ((await env.client.search({ index: env.alertsPattern, size, ignore_unavailable: true, body: { query: { bool: { filter: [...base, ...filter] } }, sort: [{ timestamp: 'asc' }] } } as any)).body as any)?.hits?.hits ?? [];
    const start = await q([isGuid ? { term: { 'data.win.eventdata.processGuid': ref } } : anyField(['data.win.eventdata.image'], ref, true), { term: { 'data.win.system.eventID': '1' } }], 5);
    if (!start.length) return { found: false, note: `no Sysmon process-creation event for "${ref}" on ${a.name} (no Sysmon, or outside the window)` };
    const root = start[0]._source?.data?.win?.eventdata ?? {};
    const guid = root.processGuid;
    // parent chain: walk parentProcessGuid upward (max 5)
    const chain: any[] = [];
    let pg = root.parentProcessGuid;
    for (let d = 0; d < 5 && pg; d++) {
      const p = await q([{ term: { 'data.win.eventdata.processGuid': pg } }, { term: { 'data.win.system.eventID': '1' } }], 1);
      if (!p.length) { chain.push({ guid: pg, image: d === 0 ? root.parentImage : undefined, note: 'creation not in the alert index' }); break; }
      chain.push(ev(p[0]));
      pg = p[0]._source?.data?.win?.eventdata?.parentProcessGuid;
    }
    const children = guid ? await q([{ term: { 'data.win.eventdata.parentProcessGuid': guid } }], 20) : [];
    const activity = guid ? await q([{ term: { 'data.win.eventdata.processGuid': guid } }, { terms: { 'data.win.system.eventID': ['3', '11', '13', '22'] } }], 30) : [];
    return { found: true, agent: a.name, process: ev(start[0]), parents: chain, children: children.map(ev), activity: activity.map(ev) };
  },

  async host_vulnerabilities(i, env) {
    const a = await resolveAgentRef(env, i.agent);
    if (!a) return { error: `agent "${i.agent}" is not enrolled` };
    if (!(await sameClient(env, a))) return { error: `${a.name} belongs to a different client` };
    try {
      const r = await env.client.search({
        index: 'wazuh-states-vulnerabilities-*', size: 15, ignore_unavailable: true, track_total_hits: true,
        body: {
          query: { bool: { filter: [{ term: { 'agent.id': a.id } }, { terms: { 'vulnerability.severity': ['Critical', 'High'] } }] } },
          sort: [{ 'vulnerability.score.base': { order: 'desc', unmapped_type: 'float' } }],
          _source: ['vulnerability.id', 'vulnerability.severity', 'vulnerability.score.base', 'package.name', 'package.version', 'vulnerability.description'],
          aggs: { sev: { terms: { field: 'vulnerability.severity', size: 5 } } },
        },
      } as any);
      const b: any = r.body;
      return {
        agent: a.name, critical_high: b?.hits?.total?.value ?? 0,
        by_severity: Object.fromEntries((b?.aggregations?.sev?.buckets ?? []).map((x: any) => [x.key, x.doc_count])),
        top: (b?.hits?.hits ?? []).map((h: any) => {
          const s = h._source;
          return `${s.vulnerability?.id} ${s.vulnerability?.severity} ${s.vulnerability?.score?.base ?? ''} ${s.package?.name} ${s.package?.version} — ${String(s.vulnerability?.description ?? '').slice(0, 140)}`;
        }),
      };
    } catch (e: any) {
      return { error: `vulnerability index not readable: ${e?.message ?? e}` };
    }
  },

  async auth_activity(i, env) {
    const type = String(i.entity_type ?? 'user');
    const value = String(i.value ?? '').trim();
    if (!value) return { error: 'no value' };
    const ent = anyField(ENTITY_FIELDS[type] ?? ENTITY_FIELDS.user, value);
    const since = WINDOW[i.window] ?? 'now-7d';
    const ok = { terms: { 'rule.groups': ['authentication_success'] } };
    const bad = { terms: { 'rule.groups': ['authentication_failed', 'authentication_failures', 'invalid_login'] } };
    const r = await env.client.search({
      index: env.alertsPattern, size: 0, ignore_unavailable: true,
      body: {
        query: { bool: { filter: [{ range: { timestamp: { gte: since } } }, ent] } },
        aggs: {
          agents: { terms: { field: 'agent.id', size: 20 }, aggs: { name: { terms: { field: 'agent.name', size: 1 } }, ok: { filter: ok }, bad: { filter: bad } } },
          ok_total: { filter: ok }, bad_total: { filter: bad },
        },
      },
    } as any);
    const agg: any = (r.body as any)?.aggregations ?? {};
    const succ = await env.client.search({
      index: env.alertsPattern, size: 10, ignore_unavailable: true,
      body: { query: { bool: { filter: [{ range: { timestamp: { gte: since } } }, ent, ok] } }, sort: [{ timestamp: 'desc' }] },
    } as any);
    const per: any[] = [];
    for (const x of agg.agents?.buckets ?? []) {
      const ag = { id: String(x.key), name: String(x.name?.buckets?.[0]?.key ?? x.key) };
      if (!(await sameClient(env, ag))) continue;
      per.push({ agent: ag.name, success: x.ok?.doc_count ?? 0, failed: x.bad?.doc_count ?? 0 });
    }
    return {
      entity: `${type} ${value}`, success_total: agg.ok_total?.doc_count ?? 0, failed_total: agg.bad_total?.doc_count ?? 0, per_agent: per,
      latest_successes: ((succ.body as any)?.hits?.hits ?? []).filter((h: any) => per.some((p) => p.agent === h._source?.agent?.name)).map((h: any) => compactAlert(h._source)),
    };
  },
};

// ------------------------------------------------------------ executors

type Exec = (input: any, env: ToolEnv) => Promise<unknown>;

const EXEC: Record<string, Exec> = {
  async search_alerts(i, env) {
    const size = Math.max(1, Math.min(20, Number(i.size) || 10));
    const q = String(i.query ?? '').trim() || '*';
    const r = await env.client.search({
      index: env.alertsPattern, size, ignore_unavailable: true, track_total_hits: true,
      body: {
        query: { bool: { filter: [{ range: { timestamp: { gte: WINDOW[i.window] ?? 'now-24h' } } }, { query_string: { query: q, analyze_wildcard: true, default_operator: 'AND', lenient: true } }] } },
        sort: [{ timestamp: 'desc' }],
        aggs: {
          rules: { terms: { field: 'rule.id', size: 8 }, aggs: { d: { terms: { field: 'rule.description', size: 1 } } } },
          agents: { terms: { field: 'agent.name', size: 8 } },
          srcips: { terms: { field: 'data.srcip', size: 8 } },
          users: { terms: { field: 'data.win.eventdata.targetUserName', size: 5 } },
          dstusers: { terms: { field: 'data.dstuser', size: 5 } },
        },
      },
    } as any);
    const b: any = r.body;
    const terms = (k: string) => (b?.aggregations?.[k]?.buckets ?? []).map((x: any) => `${x.key} (${x.doc_count})`);
    return {
      total: b?.hits?.total?.value ?? 0,
      top_rules: (b?.aggregations?.rules?.buckets ?? []).map((x: any) => `${x.key} ${x.d?.buckets?.[0]?.key ?? ''} (${x.doc_count})`),
      top_agents: terms('agents'), top_srcips: terms('srcips'), top_users: [...terms('users'), ...terms('dstusers')],
      alerts: (b?.hits?.hits ?? []).map((h: any) => compactAlert(h._source)),
    };
  },

  async agent_details(i, env) {
    const ref = String(i.agent ?? '').trim();
    if (ref === '000' || /^manager$/i.test(ref)) return { id: '000', name: 'manager', note: 'the Wazuh manager itself (SOC infrastructure)' };
    const all = await env.agents();
    const a = all.find((x) => x.id === ref || x.id === ref.padStart(3, '0')) ?? all.find((x) => x.name.toLowerCase() === ref.toLowerCase());
    if (!a) return { error: `agent "${ref}" is not enrolled` };
    const c = await env.clientOf({ id: a.id, name: a.name, group: a.group });
    const r = await env.client.search({
      index: env.alertsPattern, size: 0, ignore_unavailable: true,
      body: {
        query: { bool: { filter: [{ term: { 'agent.id': a.id } }, { range: { timestamp: { gte: 'now-7d' } } }] } },
        aggs: { rules: { terms: { field: 'rule.description', size: 10 } }, levels: { max: { field: 'rule.level' } } },
      },
    } as any);
    const b: any = r.body;
    return {
      id: a.id, name: a.name, ip: a.ip, status: a.status, os: [a.os?.name, a.os?.version].filter(Boolean).join(' '), platform: a.os?.platform,
      groups: a.group ?? [], client: c ? { name: c.name, notes: c.notes || undefined } : 'no client mapped',
      alerts_7d: b?.hits?.total?.value ?? 0, max_level_7d: b?.aggregations?.levels?.value ?? 0,
      usual_alerts_7d: (b?.aggregations?.rules?.buckets ?? []).map((x: any) => `${x.key} (${x.doc_count})`),
    };
  },

  async ueba_profile(i, env) {
    const type = String(i.entity_type ?? 'ip');
    const entity = String(i.entity ?? '').trim();
    if (!entity) return { found: false };
    for (const id of [`${type}:${entity}`, `${type}:${entity.toLowerCase()}`]) {
      try {
        const doc = (await env.client.get({ index: 'wazuh-ueba-latest', id })).body?._source as any;
        if (doc) {
          return {
            found: true, score: Math.round(doc.score ?? 0), band: doc.band, watchlisted: !!doc.watchlisted, alerts: doc.alerts, alerts_24h: doc.alerts_24h,
            tactics: doc.tactics, countries: doc.countries, top_rules: doc.top_rules, related: doc.related, auth_failed: doc.auth_failed,
            auth_success: doc.auth_success, open_anomalies: doc.anomalies_open, first_seen: doc.first_seen, last_seen: doc.last_seen,
          };
        }
      } catch { /* not found / no index */ }
    }
    return { found: false, note: `no UEBA profile for ${type} ${entity}` };
  },

  async geoip(i, env) {
    const ip = String(i.ip ?? '').trim();
    if (!IP_RE.test(ip)) return { error: `"${ip}" is not an IP address` };
    if (PRIVATE_RE.test(ip)) return { private: true, note: `${ip} is a private / internal address` };
    const r = await env.client.search({
      index: env.alertsPattern, size: 1, ignore_unavailable: true,
      body: { query: { bool: { filter: [{ term: { 'data.srcip': ip } }, { exists: { field: 'data.geo.country_iso_code' } }] } }, sort: [{ timestamp: 'desc' }], _source: ['data.geo', 'data.as'] },
    } as any);
    const d = (r.body as any)?.hits?.hits?.[0]?._source?.data;
    if (!d?.geo) return { found: false, note: `no GeoIP record for ${ip} yet` };
    return { country: d.geo.country_name, country_code: d.geo.country_iso_code, city: d.geo.city_name, asn: d.as?.number, org: d.as?.organization?.name, flags: d.geo.flags };
  },

  async threat_intel(i, env) {
    const ind = String(i.indicator ?? '').trim();
    if (!ind) return { error: 'no indicator' };
    if (i.indicator_type === 'ip' && PRIVATE_RE.test(ind)) return { note: `${ind} is private — no public reputation` };
    return threatIntel(env.settings, String(i.indicator_type ?? 'ip'), ind);
  },

  async past_decisions(i, env) {
    const filter: any[] = [{ term: { rule_id: String(i.rule_id ?? env.incident.rule_id) } }, { exists: { field: 'verdict.classification' } }, { range: { created_at: { gte: 'now-30d' } } }];
    if (i.agent) filter.push({ term: { 'agent.name': String(i.agent) } });
    if (i.entity) filter.push({ term: { 'entity.value': String(i.entity) } });
    const r = await env.client.search({
      index: INDEX.incidents, size: 10, ignore_unavailable: true,
      body: {
        query: { bool: { filter, must_not: [{ term: { id: env.incident.id } }] } },
        sort: [{ 'feedback.at': { order: 'desc', missing: '_last', unmapped_type: 'date' } }, { created_at: 'desc' }],
        _source: ['id', 'created_at', 'agent.name', 'entity', 'alert_count', 'status', 'verdict.classification', 'verdict.confidence', 'verdict.title', 'verdict.reasoning', 'feedback'],
      },
    } as any);
    const hits = (r.body as any)?.hits?.hits ?? [];
    if (!hits.length) return { count: 0, note: 'no earlier decisions for this rule in 30 days' };
    return {
      count: hits.length,
      decisions: hits.map((h: any) => {
        const s = h._source;
        return {
          when: s.created_at, agent: s.agent?.name, entity: s.entity?.value, alerts: s.alert_count, status: s.status,
          ai: `${s.verdict?.classification} (${Math.round((s.verdict?.confidence ?? 0) * 100)}%) — ${s.verdict?.title ?? ''}`,
          ai_reasoning: String(s.verdict?.reasoning ?? '').slice(0, 300),
          human: s.feedback ? `${s.feedback.by} labelled it ${s.feedback.label}${s.feedback.comment ? `: ${s.feedback.comment}` : ''}` : undefined,
        };
      }),
    };
  },
};

export async function runTool(name: string, input: any, env: ToolEnv): Promise<{ output: string; error: boolean }> {
  const fn = EXEC[name] ?? INVESTIGATION_EXEC[name];
  if (!fn) return { output: `Unknown tool ${name}`, error: true };
  try {
    return { output: render(await fn(input ?? {}, env)), error: false };
  } catch (e: any) {
    return { output: `Tool failed: ${e?.message ?? e}`, error: true };
  }
}
