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
  const fn = EXEC[name];
  if (!fn) return { output: `Unknown tool ${name}`, error: true };
  try {
    return { output: render(await fn(input ?? {}, env)), error: false };
  } catch (e: any) {
    return { output: `Tool failed: ${e?.message ?? e}`, error: true };
  }
}
