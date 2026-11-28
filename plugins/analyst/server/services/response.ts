/*
 * Containment proposed by the deep investigation.
 *
 * The model only PROPOSES. This file decides what a proposal may become:
 *
 *  validate   every proposal is checked before anyone sees an Approve
 *             button — the target must exist, belong to the incident's own
 *             client (tenant isolation), and appear in the evidence (the
 *             incident or the investigation's tool results), so text planted
 *             in a log line cannot make the agent target an arbitrary host,
 *             account or IP. Internal IPs are never blocked. Failing
 *             proposals are kept, as `blocked`, with the reason.
 *  auto       with response_mode auto_low_risk, only two shapes run without
 *             a person: evidence collection on the incident's own endpoint,
 *             and a timed (<= 24 h) block of the incident's own external
 *             source IP on the endpoint it attacked, when triage said
 *             true_positive at >= 80 %. Everything else waits for approval.
 *  execute    an approved action becomes an ad-hoc run in the Workflows
 *             engine (socblitzWorkflow start contract), so its kill switch,
 *             protected IPs / accounts / agents, live-action budget, simulate
 *             mode and audit events all apply, and the run is listed under
 *             Workflows › Runs.
 */
import type { Logger } from '../../../../src/core/server';
import type { AnalystSettings, Client, Incident, ResponseAction, ResponseActionType, ResponseStatus } from '../../common';
import type { ManagerAgent } from './manager';
import { newId } from './store';

/** Structural copy of socblitzWorkflow's start contract (plugins/workflow/server/types.ts). */
export interface WorkflowContract {
  respond(input: {
    source: string; name: string; steps: Array<{ id: string; type: string; name?: string; params: Record<string, any> }>;
    alert: Record<string, any>; containment: 'simulate' | 'live'; startedBy: string; manualMinutes?: number;
  }): Promise<{ id: string; status: string }>;
  getRun(id: string): Promise<any | undefined>;
}

const TYPES: ResponseActionType[] = ['block_ip', 'disable_account', 'isolate_host', 'collect_triage'];
const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$/i;
const PRIVATE_RE = /^(10\.|127\.|0\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|23\d\.|24\d\.|25[0-5]\.|::1$|fc|fd|fe80)/i;
const BUILTIN_ACCOUNTS = /^(root|administrator|admin|system|local service|network service|wazuh|wazuh-wui|nt authority\\.*)$/i;
const RUN_DONE = ['success', 'failed', 'stopped', 'cancelled'];

export interface ProposalContext {
  incident: Incident;
  client?: Client;
  /** Everything the investigation saw: incident sample + all tool outputs, lower-cased. */
  evidence: string;
  agents: ManagerAgent[];
  clientOf(agent: { id?: string; name?: string; group?: string[] }): Promise<Client | undefined>;
}

const findAgent = (agents: ManagerAgent[], ref: string, inc: Incident): { id: string; name: string; group?: string[]; os?: ManagerAgent['os'] } | undefined => {
  const r = ref.trim().toLowerCase();
  if (!r) return undefined;
  if (r === inc.agent.name.toLowerCase() || r === inc.agent.id) {
    const a = agents.find((x) => x.id === inc.agent.id);
    return a ?? { id: inc.agent.id, name: inc.agent.name };
  }
  return agents.find((x) => x.id === r || x.id === r.padStart(3, '0')) ?? agents.find((x) => x.name.toLowerCase() === r);
};

/** Turn the model's plan into validated actions (status proposed or blocked). */
export async function validatePlan(plan: Array<{ action: string; ip: string; user: string; agent: string; duration_minutes: number; reason: string; risk: string }>, ctx: ProposalContext): Promise<ResponseAction[]> {
  const out: ResponseAction[] = [];
  const seen = new Set<string>();
  const inc = ctx.incident;
  for (const p of plan) {
    const type = p.action as ResponseActionType;
    const a: ResponseAction = {
      id: newId(), type, duration_s: 0, reason: p.reason || '(no reason given)', risk: (p.risk as any) || 'high', status: 'proposed',
    };
    const block = (why: string) => { a.status = 'blocked'; a.detail = why; };
    if (!TYPES.includes(type)) { a.type = 'collect_triage'; block(`unknown action "${p.action}"`); out.push(a); continue; }

    // target endpoint: defaults to the incident's own
    const agent = findAgent(ctx.agents, p.agent || inc.agent.name, inc);
    if (agent) a.agent = { id: agent.id, name: agent.name };
    if (!agent) block(`endpoint "${p.agent}" is not enrolled`);
    else if (agent.id !== inc.agent.id) {
      const theirs = (await ctx.clientOf(agent))?.name;
      if ((theirs ?? undefined) !== (inc.client ?? undefined)) block(`${agent.name} belongs to ${theirs ? `client ${theirs}` : 'no client'}, not ${inc.client ?? 'this incident\'s (unmapped) client'} — cross-client actions are never allowed`);
      else if (!ctx.evidence.includes(agent.name.toLowerCase())) block(`${agent.name} does not appear in the incident or the investigation's evidence`);
    }

    if (type === 'block_ip') {
      a.ip = p.ip;
      a.duration_s = Math.min(p.duration_minutes, 43200) * 60;
      if (!IP_RE.test(p.ip)) block(`"${p.ip}" is not an IP address`);
      else if (PRIVATE_RE.test(p.ip)) block(`${p.ip} is an internal / reserved address — never blocked by the AI`);
      else if (!ctx.evidence.includes(p.ip.toLowerCase())) block(`${p.ip} does not appear in the incident or the investigation's evidence`);
      else if (ctx.agents.some((x) => x.ip === p.ip)) block(`${p.ip} is the address of an enrolled endpoint`);
    } else if (type === 'disable_account') {
      a.user = p.user;
      a.duration_s = Math.min(p.duration_minutes, 43200) * 60;
      const bare = p.user.replace(/^.*\\/, '').replace(/@.*$/, '');
      if (!bare) block('no account given');
      else if (BUILTIN_ACCOUNTS.test(bare) || /\$$/.test(bare)) block(`${p.user} is a built-in / machine account — disable it by hand if you are sure`);
      else if (!ctx.evidence.includes(bare.toLowerCase())) block(`${p.user} does not appear in the incident or the investigation's evidence`);
      else if (agent && /windows/i.test(`${agent.os?.platform ?? ''} ${agent.os?.name ?? ''}`)) block(`${agent.name} is Windows — disable ${p.user} in AD / Entra ID`);
    }
    if (agent?.id === '000' && type !== 'block_ip') block('the Wazuh manager is SOC infrastructure — only IP blocks run there');

    const key = `${a.type}|${a.ip ?? ''}|${a.user ?? ''}|${a.agent?.id ?? ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(a);
  }
  return out;
}

/** The shapes that may run without a person in auto_low_risk mode. */
export function autoEligible(a: ResponseAction, inc: Incident): boolean {
  if (a.status !== 'proposed' || a.risk !== 'low' || a.agent?.id !== inc.agent.id) return false;
  if (a.type === 'collect_triage') return inc.agent.id !== '000';
  if (a.type === 'block_ip') {
    const v = inc.verdict;
    return inc.entity?.type === 'ip' && a.ip === inc.entity.value && a.duration_s > 0 && a.duration_s <= 86400
      && v?.classification === 'true_positive' && (v.confidence ?? 0) >= 0.8;
  }
  return false;
}

export function stepFor(a: ResponseAction, s: AnalystSettings): { id: string; type: string; name: string; params: Record<string, any> } {
  const agent = a.agent?.id ?? '';
  switch (a.type) {
    case 'block_ip': return { id: 'block', type: 'contain.block_ip', name: `Block ${a.ip}`, params: { ip: a.ip, scope: 'agents', agents: agent, timeout_s: a.duration_s } };
    case 'disable_account': return { id: 'disable', type: 'contain.disable_account', name: `Disable ${a.user}`, params: { user: a.user, agent, timeout_s: a.duration_s } };
    case 'isolate_host': return { id: 'isolate', type: 'contain.isolate_host', name: `Isolate ${a.agent?.name}`, params: { agent, message: `${s.email_signature || 'The SOC'} isolated this device after a security incident. Please contact IT.` } };
    default: return { id: 'collect', type: 'contain.collect_triage', name: `Collect evidence from ${a.agent?.name}`, params: { agent, preset: 'triage' } };
  }
}

/** Map a finished Workflows run onto the action. */
export function fromRun(a: ResponseAction, run: any): ResponseAction {
  if (!run) return { ...a, status: 'failed', detail: 'the Workflows run is gone' };
  if (!RUN_DONE.includes(run.status)) return a;
  const r = (run.results ?? [])[0];
  const status: ResponseStatus = run.status !== 'success' ? 'failed'
    : r?.status === 'simulated' ? 'simulated' : r?.status === 'skipped' ? 'skipped' : r?.status === 'failed' ? 'failed' : 'done';
  return { ...a, status, detail: r?.summary ?? r?.error ?? run.error ?? run.status, executed_at: run.finished_at ?? new Date().toISOString() };
}

export class Responder {
  constructor(private readonly workflows: () => WorkflowContract | undefined, readonly logger: Logger) {}

  available(): { ok: boolean; error?: string } {
    return this.workflows() ? { ok: true } : { ok: false, error: 'Workflows plugin (socblitzWorkflow 1.0.6+) is not installed — approved actions cannot run' };
  }

  /** Start the run; resolves when it has finished (containment steps take seconds) or after 90 s. */
  async execute(a: ResponseAction, inc: Incident, s: AnalystSettings, actor: string): Promise<ResponseAction> {
    const wf = this.workflows();
    if (!wf) return { ...a, status: 'failed', detail: this.available().error };
    const started = await wf.respond({
      source: 'ai-analyst',
      name: `AI analyst response — ${inc.verdict?.title ?? inc.rule_description}`.slice(0, 200),
      steps: [stepFor(a, s)],
      alert: { ...(inc.sample ?? {}), agent: { ...(inc.sample?.agent ?? {}), id: a.agent?.id ?? inc.agent.id, name: a.agent?.name ?? inc.agent.name } },
      containment: s.response_containment,
      startedBy: actor,
    });
    let cur: ResponseAction = { ...a, status: 'running', run_id: started.id };
    for (let i = 0; i < 45; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      const run = await wf.getRun(started.id).catch(() => undefined);
      cur = fromRun(cur, run);
      if (cur.status !== 'running') return cur;
    }
    return cur;
  }

  /** Refresh actions still marked running (e.g. after a restart). */
  async refresh(actions: ResponseAction[]): Promise<{ actions: ResponseAction[]; changed: boolean }> {
    const wf = this.workflows();
    if (!wf) return { actions, changed: false };
    let changed = false;
    const out: ResponseAction[] = [];
    for (const a of actions) {
      if (a.status === 'running' && a.run_id) {
        const next = fromRun(a, await wf.getRun(a.run_id).catch(() => undefined));
        if (next.status !== a.status) changed = true;
        out.push(next);
      } else out.push(a);
    }
    return { actions: out, changed };
  }
}
