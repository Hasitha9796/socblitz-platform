/*
 * Shared model for the SocBlitz AI Analyst: what an incident is (a group of
 * related alerts), what the AI decided about it and why, which client it
 * belongs to, and the settings that bound what the analyst may do.
 */
export const PLUGIN_ID = 'socblitzAnalyst';
export const APP_ID = 'socblitz-analyst';
export const PLUGIN_NAME = 'AI Analyst';
export const API_BASE = '/api/socblitz_analyst';
/** Same nav section as the SOC Overview (socblitzSoc registers it with this id). */
export const NAV_CATEGORY = { id: 'socblitz_soc', label: 'SOC', euiIconType: 'securityAnalyticsApp' as const, order: 1 };

// ---------------------------------------------------------------- verdicts

export type Classification = 'true_positive' | 'suspicious' | 'benign' | 'false_positive';
export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: Severity[] = ['informational', 'low', 'medium', 'high', 'critical'];
export const severityRank = (s?: string) => Math.max(0, SEVERITIES.indexOf((s ?? 'informational') as Severity));

export const CLASSIFICATION_LABEL: Record<Classification, string> = {
  true_positive: 'True positive',
  suspicious: 'Suspicious',
  benign: 'Benign (expected activity)',
  false_positive: 'False positive',
};

/** Case Management categories (wazuhCaseManagement common/constants CASE_CATEGORIES). */
export const CASE_CATEGORIES = [
  'malware', 'intrusion_attempt', 'data_exfiltration', 'policy_violation', 'vulnerability', 'phishing',
  'denial_of_service', 'insider_threat', 'unauthorized_access', 'other',
] as const;
export type CaseCategory = typeof CASE_CATEGORIES[number];

export interface Verdict {
  classification: Classification;
  /** 0..1 — how sure the analyst is of the classification. */
  confidence: number;
  severity: Severity;
  category: CaseCategory;
  /** One line, used as the case title and email subject. */
  title: string;
  /** What happened, for the SOC (technical). */
  summary: string;
  /** Why this classification: the evidence for and against. */
  reasoning: string;
  /** What happened, for the client (plain language, no internal jargon). */
  client_summary: string;
  recommended_actions: string[];
  iocs: Array<{ type: string; value: string }>;
  mitre: string[];
  /** A pattern this verdict holds for, so repeats can be closed without a new investigation. */
  tuning_suggestion?: string;
}

// ---------------------------------------------------------------- investigation + response

/**
 * Stage 2: after triage escalates an incident, a second agent investigates
 * it in depth (timeline, lateral spread, process lineage, exposure) and
 * proposes containment. Proposals are executed by the Workflows engine
 * (socblitzWorkflow) only after a person approves them — except the low-risk
 * ones when response_mode is auto_low_risk.
 */
export type ResponseActionType = 'block_ip' | 'disable_account' | 'isolate_host' | 'collect_triage';
export const RESPONSE_LABEL: Record<ResponseActionType, string> = {
  block_ip: 'Block IP', disable_account: 'Disable account', isolate_host: 'Isolate host', collect_triage: 'Collect evidence',
};
export type ResponseStatus =
  | 'proposed'   // waiting for a person
  | 'rejected'   // a person said no
  | 'blocked'    // the engine refused it (cross-client, protected, not in evidence…) — never executable
  | 'running'    // a Workflows run is executing it
  | 'done'       // executed live
  | 'simulated'  // executed in simulate mode ("would have…")
  | 'skipped'    // the Workflows engine skipped it (protected target, unsupported OS)
  | 'failed';

export interface ResponseAction {
  id: string;
  type: ResponseActionType;
  ip?: string;
  user?: string;
  agent?: { id: string; name: string };
  /** block_ip / disable_account: undo after this many seconds (0 = permanent). */
  duration_s: number;
  reason: string;
  risk: 'low' | 'medium' | 'high';
  status: ResponseStatus;
  /** Why the engine blocked it, or what the run reported. */
  detail?: string;
  /** Executed without a person (response_mode auto_low_risk). */
  auto?: boolean;
  decided_by?: string;
  decided_at?: string;
  comment?: string;
  run_id?: string;
  executed_at?: string;
}

export interface TimelineEntry { ts: string; host: string; event: string; significance: 'context' | 'initial_access' | 'execution' | 'persistence' | 'privilege' | 'lateral' | 'exfiltration' | 'impact' | 'defense_evasion' | 'discovery' | 'other' }

export interface Investigation {
  status: 'running' | 'done' | 'failed';
  started_at: string;
  finished_at?: string;
  started_by: string;
  /** What happened, end to end, for the SOC. */
  narrative?: string;
  root_cause?: string;
  impact?: string;
  /** Is the attacker still active / did containment hold. */
  attack_status?: 'ongoing' | 'contained' | 'unsuccessful' | 'unknown';
  confidence?: number;
  timeline?: TimelineEntry[];
  scope?: { hosts: string[]; users: string[]; ips: string[] };
  mitre?: string[];
  open_questions?: string[];
  trace?: TraceEntry[];
  usage?: Usage;
  error?: string;
}

// ---------------------------------------------------------------- incidents

export type IncidentStatus =
  | 'queued'      // waiting for the AI
  | 'triaging'    // the AI is investigating it now
  | 'closed'      // false positive / benign — closed by the AI (or a person)
  | 'escalated'   // real or suspicious — case opened, client told
  | 'review'      // the AI wasn't sure, failed or was told not to act: a person decides
  | 'skipped';    // over budget or the analyst is off — never investigated

export const STATUS_LABEL: Record<IncidentStatus, string> = {
  queued: 'queued', triaging: 'investigating', closed: 'closed', escalated: 'escalated', review: 'needs review', skipped: 'not triaged',
};

export interface AlertRef { id: string; index: string; timestamp: string; level: number }

export interface TraceEntry {
  at: string;
  tool: string;
  input: Record<string, any>;
  /** Trimmed tool output as the model saw it. */
  output: string;
  error?: boolean;
  ms: number;
}

export interface Usage {
  model: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  turns: number;
  ms: number;
  /** USD, from the price table below. */
  cost: number;
  /** Model that actually answered (differs from `model` after a refusal fallback). */
  served_by?: string;
}

export interface Incident {
  id: string;
  /** rule | agent | entity — alerts with the same key inside the window join this incident. */
  key: string;
  rule_id: string;
  rule_description: string;
  rule_level: number;
  rule_groups: string[];
  mitre: string[];
  agent: { id: string; name: string; ip?: string };
  client?: string;
  entity?: { type: 'ip' | 'user' | 'none'; value: string };
  first_seen: string;
  last_seen: string;
  alert_count: number;
  /** First 50 alerts; the rest are counted. */
  alerts: AlertRef[];
  /** The first alert in full — what the AI starts from. */
  sample: Record<string, any>;
  status: IncidentStatus;
  verdict?: Verdict;
  trace?: TraceEntry[];
  usage?: Usage;
  /** Closed or escalated by repeating an earlier decision instead of a new investigation. */
  precedent?: { incident_id: string; by: 'ai' | 'human'; label: Classification };
  case?: { id: string; case_number?: string; reused?: boolean };
  email?: { at: string; to: string[]; subject: string; ok: boolean; error?: string; reason?: string };
  feedback?: { label: Classification; by: string; at: string; comment?: string };
  decided_by?: string;
  note?: string;
  error?: string;
  investigation?: Investigation;
  response?: ResponseAction[];
  /** Count of response actions waiting for a person (queryable). */
  response_pending?: number;
  created_at: string;
  updated_at: string;
  triaged_at?: string;
}

// ---------------------------------------------------------------- clients

export interface Client {
  id: string;
  name: string;
  /** Where incident emails go. */
  emails: string[];
  /** Agents that belong to this client: ids, names, or name globs (web-*). */
  agents: string[];
  /** Agents in any of these Wazuh agent groups belong to this client. */
  groups: string[];
  /** Only escalations at or above this severity are emailed. */
  min_email_severity: Severity;
  /** Context the analyst should know (business hours, VPN ranges, admins, scanners…). */
  notes: string;
  enabled: boolean;
  updated_at?: string;
  updated_by?: string;
}

// ---------------------------------------------------------------- settings

export type AnalystMode = 'active' | 'shadow';

export interface AnalystSettings {
  id: 'settings';
  enabled: boolean;
  /** active: close / open cases / email. shadow: decide and record only. */
  mode: AnalystMode;
  anthropic_api_key: string;
  model: string;
  effort: 'low' | 'medium' | 'high' | 'xhigh' | 'max';
  /** Alerts below this level are never triaged. */
  min_level: number;
  /** Rule ids never triaged (noise you have accepted). */
  ignore_rule_ids: string[];
  /** Rule groups never triaged. */
  ignore_groups: string[];
  /** Alerts with the same rule, agent and entity inside this many minutes join one incident. */
  group_window_min: number;
  /** FP / benign verdicts at or above this confidence are closed without a person. */
  close_confidence: number;
  /** TP / suspicious verdicts always open a case; the client is emailed only at or above this confidence. */
  escalate_confidence: number;
  /** Incidents at or above this rule level are never auto-closed — a FP verdict goes to review. */
  never_close_level: number;
  /** Repeat an earlier FP/benign decision for the same rule + agent + entity seen within this many hours (0 = always investigate). */
  precedent_hours: number;
  max_triage_per_hour: number;
  /** USD per day across all investigations; 0 = no cap. */
  daily_budget_usd: number;
  /** Investigations running at the same time. */
  concurrency: number;
  max_tool_calls: number;
  email_enabled: boolean;
  /** Also copied on every client email (the SOC mailbox). */
  email_cc: string[];
  /** Sent when an escalation has no client (unknown agent). Empty = not emailed. */
  fallback_emails: string[];
  email_signature: string;
  /** Case assignee for escalations (a dashboard user), empty = unassigned. */
  case_assignee: string;
  /** Free text for every investigation: environment, known scanners, policies. */
  soc_context: string;
  alerts_pattern: string;
  poll_seconds: number;
  forward_events: boolean;
  abuseipdb_key: string;
  virustotal_key: string;
  /** Run the deep investigation on escalations at or above investigate_min_severity. */
  investigate_enabled: boolean;
  investigate_min_severity: Severity;
  /** '' = the triage model. */
  investigate_model: string;
  investigate_max_tool_calls: number;
  /** off: no containment proposals. propose: every action needs a person. auto_low_risk: low-risk actions run on their own. */
  response_mode: 'off' | 'propose' | 'auto_low_risk';
  /** Approved actions run in this Workflows containment mode. simulate = record "would have…" only. */
  response_containment: 'simulate' | 'live';
  updated_at?: string;
  updated_by?: string;
}

export const DEFAULT_MODEL = 'claude-opus-5-5';
export const MODELS = [
  { value: 'claude-opus-5-5', text: 'Claude Opus 5.5 (most accurate)' },
  { value: 'claude-sonnet-5-5', text: 'Claude Sonnet 5.5 (balanced)' },
  { value: 'claude-haiku-5-5', text: 'Claude Haiku 5.5 (cheapest)' },
];
/** USD per million tokens: input, output, cache read. Cache writes bill at 1.25x input. */
export const PRICES: Record<string, { in: number; out: number; cache: number }> = {
  'claude-opus-5-5': { in: 4, out: 20, cache: 0.2 },
  'claude-sonnet-5-5': { in: 2, out: 10, cache: 0.2 },
  'claude-haiku-5-5': { in: 0.1, out: 0.5, cache: 0.01 },
};

export const DEFAULT_SETTINGS: AnalystSettings = {
  id: 'settings',
  enabled: false,
  mode: 'active',
  anthropic_api_key: '',
  model: DEFAULT_MODEL,
  effort: 'medium',
  min_level: 7,
  ignore_rule_ids: [],
  ignore_groups: [],
  group_window_min: 60,
  close_confidence: 0.85,
  escalate_confidence: 0.6,
  never_close_level: 13,
  precedent_hours: 24,
  max_triage_per_hour: 30,
  daily_budget_usd: 20,
  concurrency: 2,
  max_tool_calls: 12,
  email_enabled: true,
  email_cc: [],
  fallback_emails: [],
  email_signature: 'SocBlitz Security Operations Centre',
  case_assignee: '',
  soc_context: '',
  alerts_pattern: '',
  poll_seconds: 30,
  forward_events: true,
  abuseipdb_key: '',
  virustotal_key: '',
  investigate_enabled: true,
  investigate_min_severity: 'medium',
  investigate_model: '',
  investigate_max_tool_calls: 20,
  response_mode: 'propose',
  response_containment: 'simulate',
};
export const SECRET_SETTINGS: Array<keyof AnalystSettings> = ['anthropic_api_key', 'abuseipdb_key', 'virustotal_key'];
export const SECRET_MASK = '••••••••';

// ---------------------------------------------------------------- status / overview

export interface EngineStatus {
  started: boolean;
  scheduler: boolean;
  enabled: boolean;
  mode: AnalystMode;
  configured: boolean;
  checkpoint?: string;
  last_poll_at?: string;
  last_poll_error?: string;
  alerts_pattern: string;
  queue: number;
  running: number;
  triaged_last_hour: number;
  spend_today: number;
  manager: { ok: boolean; error?: string };
  cases: { ok: boolean; error?: string };
  smtp: { ok: boolean; error?: string };
  workflows: { ok: boolean; error?: string };
}

export interface Overview {
  incidents_24h: number;
  alerts_24h: number;
  closed_24h: number;
  escalated_24h: number;
  review: number;
  queued: number;
  emails_24h: number;
  precedent_24h: number;
  cost_24h: number;
  cost_7d: number;
  investigations_24h: number;
  /** Response actions waiting for a person, across all incidents. */
  response_pending: number;
  response_executed_24h: number;
  /** Analyst minutes saved (7 d) at the per-incident estimate. */
  minutes_saved_7d: number;
  agreement?: { reviewed: number; agreed: number };
  per_day: Array<{ day: string; closed: number; escalated: number; review: number }>;
  by_rule: Array<{ rule_id: string; description: string; incidents: number; closed: number; escalated: number }>;
  recent: Incident[];
}

/** Minutes an L1 analyst spends on an incident, for the "time saved" figure. */
export const MANUAL_MINUTES_PER_INCIDENT = 12;
