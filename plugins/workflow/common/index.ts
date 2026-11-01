/*
 * Shared model for SocBlitz Workflows: what a workflow is, what each step type
 * takes, and what a run records. The server executes it, the UI edits it.
 */
export const PLUGIN_ID = 'socblitzWorkflow';
export const APP_ID = 'socblitz-workflow';
export const PLUGIN_NAME = 'Workflows';
export const API_BASE = '/api/socblitz_workflow';
/** Same nav section as the SOC Overview (socblitzSoc registers it with this id). */
export const NAV_CATEGORY = { id: 'socblitz_soc', label: 'SOC', euiIconType: 'securityAnalyticsApp' as const, order: 1 };

// ---------------------------------------------------------------- steps

export type StepType =
  | 'enrich.alert_history'
  | 'enrich.ueba'
  | 'enrich.agent'
  | 'enrich.geoip'
  | 'enrich.threat_intel'
  | 'condition'
  | 'approval'
  | 'wait'
  | 'set'
  | 'stop'
  | 'contain.block_ip'
  | 'contain.disable_account'
  | 'contain.isolate_host'
  | 'contain.release_host'
  | 'contain.collect_triage'
  | 'contain.active_response'
  | 'case.create'
  | 'case.comment'
  | 'case.observables'
  | 'case.status'
  | 'notify.slack'
  | 'notify.teams'
  | 'notify.webhook'
  | 'ueba.watchlist'
  | 'wazuh.event';

export interface Step {
  /** Unique within the workflow; other steps reference its output as {{steps.<id>.…}}. */
  id: string;
  type: StepType;
  name?: string;
  params: Record<string, any>;
  /** condition: true branch / approval: approved branch. */
  then?: Step[];
  /** condition: false branch / approval: rejected or timed-out branch. */
  else?: Step[];
  /** Keep going when this step fails (default: the run fails). */
  continue_on_error?: boolean;
}

/**
 * Effect class decides what simulate mode does:
 *  read     - looks things up; always runs
 *  record   - writes inside the SOC platform (cases, notifications, watchlist,
 *             Wazuh events); always runs, so demos still produce the case
 *  contain  - changes an endpoint or the network; in simulate mode it is
 *             logged as "would have…" and nothing is executed
 *  flow     - control flow
 */
export type EffectClass = 'read' | 'record' | 'contain' | 'flow';
export type StepCategory = 'Enrich' | 'Decide' | 'Contain' | 'Case' | 'Notify' | 'Flow';

export type FieldKind = 'text' | 'textarea' | 'number' | 'select' | 'switch' | 'conditions' | 'lines';
export interface FieldSpec {
  key: string;
  label: string;
  kind: FieldKind;
  help?: string;
  options?: Array<{ value: string; text: string }>;
  default?: any;
  required?: boolean;
  placeholder?: string;
}

export interface StepSpec {
  type: StepType;
  label: string;
  category: StepCategory;
  icon: string;
  effect: EffectClass;
  description: string;
  /** Has then/else branches, and what to call them. */
  branches?: [string, string];
  fields: FieldSpec[];
  /** What {{steps.<id>.…}} exposes, for the editor's hint. */
  outputs?: string[];
}

const CASE_SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];
const CASE_PRIORITIES = ['P1', 'P2', 'P3', 'P4'];
export const CASE_CATEGORIES = [
  'malware', 'intrusion_attempt', 'data_exfiltration', 'policy_violation', 'vulnerability', 'phishing', 'denial_of_service', 'insider_threat', 'unauthorized_access', 'other',
];
export const CASE_STATUSES = ['open', 'in_progress', 'waiting', 'resolved', 'closed'];
export const OBSERVABLE_TYPES = [
  'ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'email', 'filename', 'hostname', 'port', 'registry_key', 'user_account', 'process', 'other',
];
const opts = (xs: string[]) => xs.map((x) => ({ value: x, text: x }));

export const CONDITION_OPS = [
  { value: 'equals', text: 'equals' },
  { value: 'not_equals', text: 'does not equal' },
  { value: 'contains', text: 'contains' },
  { value: 'not_contains', text: 'does not contain' },
  { value: 'matches', text: 'matches regex' },
  { value: 'in_list', text: 'is one of (comma list)' },
  { value: 'gt', text: '>' },
  { value: 'gte', text: '≥' },
  { value: 'lt', text: '<' },
  { value: 'lte', text: '≤' },
  { value: 'exists', text: 'is set' },
  { value: 'not_exists', text: 'is empty' },
  { value: 'public_ip', text: 'is a public IP' },
  { value: 'private_ip', text: 'is a private IP' },
] as const;
export type ConditionOp = typeof CONDITION_OPS[number]['value'];
export interface ConditionRule { left: string; op: ConditionOp; right?: string }

const agentField = (label = 'Agent', def = '{{alert.agent.id}}'): FieldSpec => ({
  key: 'agent', label, kind: 'text', default: def, required: true, help: 'Wazuh agent id or name. 000 = the manager.',
});

export const STEP_SPECS: StepSpec[] = [
  // ---- Enrich
  {
    type: 'enrich.alert_history', label: 'Alert history', category: 'Enrich', icon: 'visBarVertical', effect: 'read',
    description: 'How often a value (IP, user, host…) appeared in alerts over a time window.',
    fields: [
      { key: 'field', label: 'Alert field', kind: 'text', default: 'data.srcip', required: true, help: 'e.g. data.srcip, data.dstuser, agent.name, data.sender' },
      { key: 'value', label: 'Value', kind: 'text', default: '{{alert.data.srcip}}', required: true },
      { key: 'window', label: 'Look back', kind: 'select', default: '24h', options: opts(['1h', '6h', '24h', '7d', '30d']) },
    ],
    outputs: ['count', 'max_level', 'rules', 'agents', 'first_seen', 'last_seen'],
  },
  {
    type: 'enrich.ueba', label: 'UEBA risk', category: 'Enrich', icon: 'user', effect: 'read',
    description: 'Current SocBlitz UEBA risk score, band and watchlist state of a user, host or IP.',
    fields: [
      { key: 'entity_type', label: 'Entity type', kind: 'select', default: 'ip', options: opts(['ip', 'user', 'host']) },
      { key: 'entity', label: 'Entity', kind: 'text', default: '{{alert.data.srcip}}', required: true },
    ],
    outputs: ['found', 'score', 'band', 'watchlisted', 'alerts', 'alerts_24h', 'tactics', 'countries'],
  },
  {
    type: 'enrich.agent', label: 'Endpoint details', category: 'Enrich', icon: 'compute', effect: 'read',
    description: 'Wazuh agent facts (OS, IP, status, groups) and whether SocBlitz Forensics can reach it.',
    fields: [agentField()],
    outputs: ['id', 'name', 'ip', 'status', 'os', 'platform', 'groups', 'forensics_online'],
  },
  {
    type: 'enrich.geoip', label: 'IP geolocation', category: 'Enrich', icon: 'globe', effect: 'read',
    description: 'Country / ASN of an IP from the GeoIP enrichment pack (the alert itself or its most recent GeoIP event).',
    fields: [{ key: 'ip', label: 'IP', kind: 'text', default: '{{alert.data.srcip}}', required: true }],
    outputs: ['found', 'country', 'country_code', 'city', 'asn', 'org', 'blocked_country', 'hosting'],
  },
  {
    type: 'enrich.threat_intel', label: 'Threat intel lookup', category: 'Enrich', icon: 'bug', effect: 'read',
    description: 'Reputation from AbuseIPDB (IPs) and VirusTotal (IPs, domains, URLs, hashes). Needs API keys in Settings; skipped otherwise.',
    fields: [
      { key: 'indicator_type', label: 'Indicator type', kind: 'select', default: 'ip', options: opts(['ip', 'domain', 'url', 'hash']) },
      { key: 'indicator', label: 'Indicator', kind: 'text', default: '{{alert.data.srcip}}', required: true },
    ],
    outputs: ['checked', 'malicious', 'score', 'sources', 'summary'],
  },
  // ---- Decide
  {
    type: 'condition', label: 'If / else', category: 'Decide', icon: 'branch', effect: 'flow', branches: ['Yes', 'No'],
    description: 'Branch on alert fields or earlier step outputs.',
    fields: [
      { key: 'match', label: 'Match', kind: 'select', default: 'all', options: [{ value: 'all', text: 'all conditions (AND)' }, { value: 'any', text: 'any condition (OR)' }] },
      { key: 'rules', label: 'Conditions', kind: 'conditions', default: [{ left: '{{alert.rule.level}}', op: 'gte', right: '10' }] },
    ],
    outputs: ['result'],
  },
  {
    type: 'approval', label: 'Analyst approval', category: 'Decide', icon: 'check', effect: 'flow', branches: ['Approved', 'Rejected / timed out'],
    description: 'Pause until an analyst approves or rejects in the Approvals tab (or the timeout decides).',
    fields: [
      { key: 'message', label: 'What is being approved', kind: 'textarea', default: 'Approve containment for {{alert.data.srcip}}?', required: true },
      { key: 'timeout_min', label: 'Timeout (minutes)', kind: 'number', default: 30 },
      { key: 'on_timeout', label: 'When it times out', kind: 'select', default: 'reject', options: [{ value: 'reject', text: 'treat as rejected' }, { value: 'approve', text: 'treat as approved' }] },
    ],
    outputs: ['decision', 'decided_by', 'comment'],
  },
  // ---- Flow
  {
    type: 'wait', label: 'Wait', category: 'Flow', icon: 'clock', effect: 'flow',
    description: 'Pause the run (e.g. let a block expire, then re-check).',
    fields: [{ key: 'seconds', label: 'Seconds', kind: 'number', default: 60 }],
  },
  {
    type: 'set', label: 'Set variable', category: 'Flow', icon: 'tag', effect: 'flow',
    description: 'Store a value as {{vars.<name>}} for later steps.',
    fields: [
      { key: 'name', label: 'Name', kind: 'text', required: true, default: 'verdict' },
      { key: 'value', label: 'Value', kind: 'text', required: true, default: '' },
    ],
  },
  {
    type: 'stop', label: 'End run', category: 'Flow', icon: 'stop', effect: 'flow',
    description: 'Finish the run here with an outcome.',
    fields: [
      { key: 'outcome', label: 'Outcome', kind: 'select', default: 'resolved', options: opts(['resolved', 'false_positive', 'escalated', 'contained']) },
      { key: 'reason', label: 'Reason', kind: 'text', default: '' },
    ],
  },
  // ---- Contain
  {
    type: 'contain.block_ip', label: 'Block IP', category: 'Contain', icon: 'lock', effect: 'contain',
    description: 'Wazuh active response on the agent(s): firewall-drop (Linux) / netsh (Windows), auto-removed by the agent after the timeout. Protected IPs are never blocked.',
    fields: [
      { key: 'ip', label: 'IP', kind: 'text', default: '{{alert.data.srcip}}', required: true },
      { key: 'scope', label: 'Where', kind: 'select', default: 'alert_agent', options: [{ value: 'alert_agent', text: 'the agent that raised the alert' }, { value: 'agents', text: 'specific agents' }, { value: 'all', text: 'every active agent' }] },
      { key: 'agents', label: 'Agents (when "specific")', kind: 'text', default: '', help: 'Comma-separated agent ids or names' },
      { key: 'timeout_s', label: 'Unblock after (seconds)', kind: 'number', default: 3600 },
    ],
    outputs: ['ip', 'agents', 'commands'],
  },
  {
    type: 'contain.disable_account', label: 'Disable account', category: 'Contain', icon: 'userAvatar', effect: 'contain',
    description: 'Wazuh active response disable-account (Linux agents; Windows/AD needs a custom AR). Protected accounts are never touched.',
    fields: [
      { key: 'user', label: 'User', kind: 'text', default: '{{alert.data.dstuser}}', required: true },
      agentField(),
      { key: 'timeout_s', label: 'Re-enable after (seconds, 0 = never)', kind: 'number', default: 0 },
    ],
  },
  {
    type: 'contain.isolate_host', label: 'Isolate host', category: 'Contain', icon: 'minusInCircle', effect: 'contain',
    description: 'Network quarantine via SocBlitz Digital Forensics: only the Digital Forensics server stays reachable.',
    fields: [agentField(), { key: 'message', label: 'Message shown to the user', kind: 'text', default: 'This device was isolated by the SOC. Please contact IT.' }],
    outputs: ['client_id', 'flow_id'],
  },
  {
    type: 'contain.release_host', label: 'Release host', category: 'Contain', icon: 'plusInCircle', effect: 'contain',
    description: 'Remove the Digital Forensics network quarantine.',
    fields: [agentField()],
    outputs: ['client_id', 'flow_id'],
  },
  {
    type: 'contain.collect_triage', label: 'Collect evidence', category: 'Contain', icon: 'inspect', effect: 'contain',
    description: 'Start a Digital Forensics collection (processes, network connections, logged-on users, autoruns) before anything is changed.',
    fields: [
      agentField(),
      { key: 'preset', label: 'Evidence', kind: 'select', default: 'triage', options: [{ value: 'triage', text: 'Live triage (processes, netstat, users)' }, { value: 'persistence', text: 'Persistence (autoruns, services, scheduled tasks)' }, { value: 'custom', text: 'Custom artifacts' }] },
      { key: 'artifacts', label: 'Custom artifacts', kind: 'text', default: '', help: 'Comma-separated Digital Forensics artifact names' },
    ],
    outputs: ['client_id', 'flow_id', 'artifacts'],
  },
  {
    type: 'contain.active_response', label: 'Run active response', category: 'Contain', icon: 'console', effect: 'contain',
    description: 'Any active-response command defined in ossec.conf (restart-wazuh, host-deny, route-null, custom scripts…).',
    fields: [
      { key: 'command', label: 'Command', kind: 'text', default: 'host-deny', required: true },
      agentField(),
      { key: 'srcip', label: 'srcip argument', kind: 'text', default: '{{alert.data.srcip}}' },
      { key: 'timeout_s', label: 'Timeout (seconds)', kind: 'number', default: 600 },
    ],
  },
  // ---- Case
  {
    type: 'case.create', label: 'Open case', category: 'Case', icon: 'documents', effect: 'record',
    description: 'Create a case in Case Management. With a dedupe key, a still-open case with the same key gets a comment instead of a duplicate.',
    fields: [
      { key: 'title', label: 'Title', kind: 'text', default: '{{alert.rule.description}}', required: true },
      { key: 'description', label: 'Description', kind: 'textarea', default: 'Alert {{alert.rule.id}} (level {{alert.rule.level}}) on {{alert.agent.name}}.\n\n{{alert.full_log}}' },
      { key: 'severity', label: 'Severity', kind: 'select', default: 'high', options: opts(CASE_SEVERITIES) },
      { key: 'priority', label: 'Priority', kind: 'select', default: 'P2', options: opts(CASE_PRIORITIES) },
      { key: 'category', label: 'Category', kind: 'select', default: 'intrusion_attempt', options: opts(CASE_CATEGORIES) },
      { key: 'tags', label: 'Tags', kind: 'text', default: 'workflow', help: 'Comma-separated' },
      { key: 'assignee', label: 'Assignee', kind: 'text', default: '' },
      { key: 'dedupe_key', label: 'Dedupe key', kind: 'text', default: '', help: 'e.g. {{alert.data.srcip}} — one open case per attacker' },
    ],
    outputs: ['id', 'case_number', 'deduplicated'],
  },
  {
    type: 'case.comment', label: 'Comment on case', category: 'Case', icon: 'editorComment', effect: 'record',
    description: 'Add a comment to the case (defaults to the one this run opened).',
    fields: [
      { key: 'case_id', label: 'Case', kind: 'text', default: '{{case.id}}' },
      { key: 'content', label: 'Comment', kind: 'textarea', default: 'Workflow {{workflow.name}}: …', required: true },
    ],
  },
  {
    type: 'case.observables', label: 'Add observables', category: 'Case', icon: 'eye', effect: 'record',
    description: 'Attach IOCs to the case, one "type: value" per line (ip, domain, url, email, hash_sha256, user_account, hostname…).',
    fields: [
      { key: 'case_id', label: 'Case', kind: 'text', default: '{{case.id}}' },
      { key: 'items', label: 'Observables', kind: 'lines', default: 'ip: {{alert.data.srcip}}', required: true },
      { key: 'is_ioc', label: 'Mark as IOC', kind: 'switch', default: true },
    ],
    outputs: ['added'],
  },
  {
    type: 'case.status', label: 'Set case status', category: 'Case', icon: 'flag', effect: 'record',
    description: 'Move the case (e.g. to resolved after an automatic false-positive check).',
    fields: [
      { key: 'case_id', label: 'Case', kind: 'text', default: '{{case.id}}' },
      { key: 'status', label: 'Status', kind: 'select', default: 'in_progress', options: opts(CASE_STATUSES) },
    ],
  },
  // ---- Notify
  {
    type: 'notify.slack', label: 'Slack message', category: 'Notify', icon: 'logoSlack', effect: 'record',
    description: 'Post to the Slack incoming webhook from Settings (or one given here).',
    fields: [
      { key: 'message', label: 'Message', kind: 'textarea', default: ':rotating_light: {{alert.rule.description}} on {{alert.agent.name}} (level {{alert.rule.level}})', required: true },
      { key: 'url', label: 'Webhook URL (optional override)', kind: 'text', default: '' },
    ],
  },
  {
    type: 'notify.teams', label: 'Teams message', category: 'Notify', icon: 'users', effect: 'record',
    description: 'Post to the Microsoft Teams incoming webhook / workflow URL from Settings (or one given here).',
    fields: [
      { key: 'title', label: 'Title', kind: 'text', default: '{{alert.rule.description}}' },
      { key: 'message', label: 'Message', kind: 'textarea', default: 'Agent {{alert.agent.name}} · level {{alert.rule.level}} · source {{alert.data.srcip}}', required: true },
      { key: 'url', label: 'Webhook URL (optional override)', kind: 'text', default: '' },
    ],
  },
  {
    type: 'notify.webhook', label: 'HTTP webhook', category: 'Notify', icon: 'link', effect: 'record',
    description: 'POST a JSON body to any URL (ticketing, paging, chat-ops, another SOAR).',
    fields: [
      { key: 'url', label: 'URL', kind: 'text', required: true, default: '' },
      { key: 'body', label: 'JSON body', kind: 'textarea', default: '{"alert": {{alert | json}}, "run": "{{run.id}}"}' },
      { key: 'header', label: 'Extra header (Name: value)', kind: 'text', default: '' },
    ],
    outputs: ['status'],
  },
  {
    type: 'ueba.watchlist', label: 'Add to UEBA watchlist', category: 'Notify', icon: 'bullseye', effect: 'record',
    description: 'Put a user, host or IP on the UEBA watchlist (raises its risk score and flags its activity).',
    fields: [
      { key: 'entity_type', label: 'Entity type', kind: 'select', default: 'ip', options: opts(['ip', 'user', 'host']) },
      { key: 'entity', label: 'Entity', kind: 'text', default: '{{alert.data.srcip}}', required: true },
      { key: 'note', label: 'Note', kind: 'text', default: 'Added by workflow {{workflow.name}}' },
    ],
  },
  {
    type: 'wazuh.event', label: 'Raise Wazuh alert', category: 'Notify', icon: 'securitySignal', effect: 'record',
    description: 'Send an event to the manager so it becomes a Wazuh alert (rules 100400-100419), e.g. "incident confirmed".',
    fields: [
      { key: 'kind', label: 'Kind', kind: 'select', default: 'incident', options: opts(['incident', 'note']) },
      { key: 'message', label: 'Message', kind: 'text', default: 'Workflow {{workflow.name}} confirmed an incident for {{alert.data.srcip}}', required: true },
      { key: 'level_hint', label: 'Severity', kind: 'select', default: 'high', options: opts(['low', 'medium', 'high', 'critical']) },
    ],
  },
];

export const STEP_SPEC: Record<StepType, StepSpec> = Object.fromEntries(STEP_SPECS.map((s) => [s.type, s])) as any;
export const CATEGORIES: StepCategory[] = ['Enrich', 'Decide', 'Contain', 'Case', 'Notify', 'Flow'];
export const CATEGORY_COLOR: Record<StepCategory, string> = {
  Enrich: '#6092C0', Decide: '#D6BF57', Contain: '#E7664C', Case: '#9170B8', Notify: '#54B399', Flow: '#98A2B3',
};

// ---------------------------------------------------------------- workflow

export interface AlertTrigger {
  /** Any of these rule ids (empty = any). */
  rule_ids: string[];
  /** Any of these rule groups (empty = any). */
  groups: string[];
  min_level: number;
  /** Optional extra Lucene query (query_string) the alert must also match. */
  query: string;
  /** Run at most once per key per window (e.g. one run per attacker IP per hour). */
  throttle_key: string;
  throttle_min: number;
}

export type ContainmentMode = 'simulate' | 'live';

export interface Workflow {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  /** simulate: containment steps are logged, not executed. */
  containment: ContainmentMode;
  trigger: AlertTrigger;
  steps: Step[];
  /** Analyst minutes this replaces per run (for the "time saved" KPI). */
  manual_minutes: number;
  template_id?: string;
  tags: string[];
  version: number;
  created_at: string;
  created_by: string;
  updated_at: string;
  updated_by: string;
  last_run_at?: string;
  runs_total?: number;
}
export type WorkflowInput = Pick<Workflow, 'name' | 'description' | 'enabled' | 'containment' | 'trigger' | 'steps' | 'manual_minutes' | 'tags' | 'template_id'>;

// ---------------------------------------------------------------- runs

export type RunStatus = 'running' | 'waiting' | 'awaiting_approval' | 'success' | 'failed' | 'stopped' | 'cancelled';
export type StepStatus = 'success' | 'failed' | 'skipped' | 'simulated' | 'waiting' | 'awaiting_approval' | 'rejected' | 'approved';

export interface StepResult {
  step_id: string;
  type: StepType;
  name: string;
  status: StepStatus;
  started_at: string;
  finished_at?: string;
  /** For condition / approval: which branch was taken. */
  branch?: 'then' | 'else';
  output?: Record<string, any>;
  /** Human-readable one-liner shown in the run timeline. */
  summary?: string;
  error?: string;
}

export interface PendingApproval {
  step_id: string;
  message: string;
  requested_at: string;
  expires_at: string;
  on_timeout: 'approve' | 'reject';
}

export interface Run {
  id: string;
  workflow_id: string;
  workflow_name: string;
  workflow_version: number;
  /** Snapshot of the steps this run executes (edits don't affect a running run). */
  steps_snapshot: Step[];
  containment: ContainmentMode;
  trigger: { kind: 'alert' | 'manual' | 'test'; alert_id?: string; alert_index?: string; rule_id?: string; rule_description?: string; level?: number; agent?: string; started_by: string };
  /** The alert (_source) the run was started with. */
  alert: Record<string, any>;
  throttle_key?: string;
  status: RunStatus;
  outcome?: string;
  started_at: string;
  finished_at?: string;
  updated_at: string;
  results: StepResult[];
  vars: Record<string, any>;
  case?: { id: string; case_number?: string };
  pending?: PendingApproval;
  /** Analyst (or timeout) decisions per approval step id. */
  decisions?: Record<string, { decision: 'approved' | 'rejected'; by: string; comment?: string; at: string; timeout?: boolean }>;
  resume_at?: string;
  /** When the first containment action executed or was simulated (time-to-contain). */
  contained_at?: string;
  error?: string;
  /** Containment actions executed (live) / simulated in this run. */
  actions_live: number;
  actions_simulated: number;
  manual_minutes: number;
}

// ---------------------------------------------------------------- settings

export interface WorkflowSettings {
  id: 'settings';
  /** Global kill switch: no new runs, waiting runs stay parked. */
  paused: boolean;
  poll_seconds: number;
  alerts_pattern: string;
  max_runs_per_hour: number;
  max_live_actions_per_hour: number;
  protected_ips: string[];
  protected_accounts: string[];
  protected_agents: string[];
  case_api_key: string;
  case_api_url: string;
  slack_webhook: string;
  teams_webhook: string;
  abuseipdb_key: string;
  virustotal_key: string;
  forward_events: boolean;
  updated_at?: string;
  updated_by?: string;
}

export const DEFAULT_SETTINGS: WorkflowSettings = {
  id: 'settings',
  paused: false,
  poll_seconds: 15,
  alerts_pattern: '',
  max_runs_per_hour: 60,
  max_live_actions_per_hour: 20,
  protected_ips: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '::1/128'],
  protected_accounts: ['root', 'administrator', 'wazuh', 'wazuh-wui', 'socblitzuser'],
  protected_agents: ['000'],
  case_api_key: '',
  case_api_url: 'https://127.0.0.1:5602',
  slack_webhook: '',
  teams_webhook: '',
  abuseipdb_key: '',
  virustotal_key: '',
  forward_events: true,
};
/** Settings fields never sent back to the browser in clear. */
export const SECRET_SETTINGS: Array<keyof WorkflowSettings> = ['case_api_key', 'slack_webhook', 'teams_webhook', 'abuseipdb_key', 'virustotal_key'];
export const SECRET_MASK = '••••••••';

// ---------------------------------------------------------------- API shapes

export interface EngineStatus {
  started: boolean;
  scheduler: boolean;
  paused: boolean;
  checkpoint?: string;
  last_poll_at?: string;
  last_poll_error?: string;
  alerts_pattern: string;
  workflows_enabled: number;
  forensics: boolean;
  manager: { ok: boolean; error?: string };
  cases: { ok: boolean; error?: string };
}

export interface Overview {
  workflows: number;
  enabled: number;
  live: number;
  runs_24h: number;
  runs_7d: number;
  failed_24h: number;
  awaiting_approval: number;
  actions_live_24h: number;
  actions_simulated_24h: number;
  cases_opened_7d: number;
  minutes_saved_7d: number;
  median_seconds_to_contain?: number;
  by_workflow: Array<{ id: string; name: string; runs: number; failed: number }>;
  per_day: Array<{ day: string; runs: number; contained: number }>;
  recent: Run[];
}

export interface AlertSample {
  _id: string;
  _index: string;
  timestamp: string;
  rule_id: string;
  level: number;
  description: string;
  agent: string;
  srcip?: string;
  source: Record<string, any>;
}

export interface Template {
  id: string;
  name: string;
  summary: string;
  scenario: string;
  mitre: string[];
  icon: string;
  needs: string[];
  workflow: WorkflowInput;
}

// ---------------------------------------------------------------- helpers

/** Walk every step (depth-first, branches included). */
export function walkSteps(steps: Step[], fn: (s: Step, depth: number) => void, depth = 0): void {
  for (const s of steps) {
    fn(s, depth);
    if (s.then) walkSteps(s.then, fn, depth + 1);
    if (s.else) walkSteps(s.else, fn, depth + 1);
  }
}

export function validateWorkflow(w: WorkflowInput): string[] {
  const errs: string[] = [];
  if (!w.name?.trim()) errs.push('Name is required');
  const ids = new Set<string>();
  walkSteps(w.steps ?? [], (s) => {
    if (!/^[a-z][a-z0-9_]{0,40}$/.test(s.id)) errs.push(`Step id "${s.id}" must be lowercase letters, digits or _`);
    if (ids.has(s.id)) errs.push(`Duplicate step id "${s.id}"`);
    ids.add(s.id);
    const spec = STEP_SPEC[s.type];
    if (!spec) { errs.push(`Unknown step type ${s.type}`); return; }
    for (const f of spec.fields) {
      const v = s.params?.[f.key];
      if (f.required && (v === undefined || v === null || (typeof v === 'string' && !v.trim()) || (Array.isArray(v) && !v.length))) {
        errs.push(`${s.name || spec.label} (${s.id}): "${f.label}" is required`);
      }
    }
  });
  if (!w.trigger) errs.push('Trigger is required');
  return errs;
}

export function defaultParams(type: StepType): Record<string, any> {
  const p: Record<string, any> = {};
  for (const f of STEP_SPEC[type].fields) if (f.default !== undefined) p[f.key] = JSON.parse(JSON.stringify(f.default));
  return p;
}

export const RUN_FINAL: RunStatus[] = ['success', 'failed', 'stopped', 'cancelled'];

export { TEMPLATES } from './templates';
