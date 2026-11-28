export const APP_ID = 'socblitzPatch';
export const PLUGIN_NAME = 'Vulnerability & Patch';
export const API_BASE = '/api/socblitz_patch';

/** Own top-level nav section, like SocBlitz Agents / SocBlitz Forensics. */
export const NAV_CATEGORY = { id: 'socblitz_patch', label: 'SocBlitz Vulnerability', euiIconType: 'securityApp' as const, order: 700 };

export const ARTIFACT = 'SocBlitz.Patch.Exec';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Untriaged';
export const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Untriaged'];
export const SEVERITY_COLOR: Record<Severity, string> = { Critical: '#bd271e', High: '#f5a700', Medium: '#d6bf57', Low: '#54b399', Untriaged: '#98a2b3' };
/** Wazuh writes "-" when the feed has no CVSS yet. */
export const normSeverity = (s?: string): Severity => (SEVERITIES.includes(s as Severity) ? (s as Severity) : 'Untriaged');

export type OsFamily = 'linux' | 'windows' | 'darwin' | 'unknown';
export type Compliance = 'compliant' | 'at_risk' | 'non_compliant' | 'unknown';
export const COMPLIANCE_COLOR: Record<Compliance, string> = { compliant: '#54b399', at_risk: '#f5a700', non_compliant: '#bd271e', unknown: '#98a2b3' };
export const COMPLIANCE_LABEL: Record<Compliance, string> = { compliant: 'Compliant', at_risk: 'At risk', non_compliant: 'Non-compliant', unknown: 'Not scanned' };

export type SevCounts = Record<Severity, number>;
export const zeroSev = (): SevCounts => ({ Critical: 0, High: 0, Medium: 0, Low: 0, Untriaged: 0 });

/** One host = one Wazuh agent (index wazuh-socblitz-patch-hosts, id = agent id). */
export interface PatchHost {
  id: string;                    // agent id
  agent_name: string;
  ip?: string;
  agent_status?: string;         // active | disconnected | ...
  groups: string[];
  os: OsFamily;
  os_name?: string;              // "Ubuntu 24.04.4 LTS", "Microsoft Windows Server 2022 ..."
  kernel?: string;
  pkg_manager?: string;
  client_id?: string;            // Digital Forensics client, when correlated
  client_online?: boolean;
  // from the last endpoint scan
  scanned_at?: string;
  scan_error?: string;
  scan_duration_ms?: number;
  updates_total: number;
  updates_security: number;
  reboot_required: boolean;
  reboot_reason?: string;
  reboot_pending_since?: string;
  last_boot?: string;
  // from the Wazuh vulnerability detector
  vulns: SevCounts;
  vulns_total: number;
  vulns_overdue: SevCounts;      // past the SLA for their severity
  vulns_fixable: number;         // an update for the affected package is available
  vulns_synced_at?: string;
  oldest_vuln_at?: string;
  // accuracy: running-kernel attribution and vendor-feed reconciliation
  running_kernel?: string;       // uname -r (scan, else the manager's os.uname)
  pending_kernel?: string;       // newest installed kernel when it is not the running one
  vulns_inactive_kernel: number; // findings on installed-but-not-running kernels (not counted)
  vulns_fixed_by_reboot: number; // running-kernel CVEs the installed newer kernel no longer has
  vulns_fix_not_offered: number; // vendor feed publishes a fix, but the host's repositories don't offer it
  vulns_fix_esm: number;         // ... and the fixed version is Ubuntu Pro / ESM only
  vulns_excepted: number;        // findings under an active exception (risk accepted / false positive / mitigated)
  // risk (threat intel + asset context)
  criticality: number;           // 1-5 effective asset criticality
  criticality_override?: number; // set by an operator; otherwise from the agent groups
  internet_facing?: boolean;
  owner?: string;
  risk: number;                  // 0-1000 host risk (TruRisk-style, explained in risk_factors)
  risk_factors: string[];
  max_cve_risk: number;          // highest CVE risk on the host (0-100)
  kev_count: number;             // open CISA KEV CVEs on the host
  priority: PriorityCounts;      // open CVEs by priority
  // compliance
  score: number;                 // 0-100
  compliance: Compliance;
  deductions: Array<{ reason: string; points: number }>;
  previous_compliance?: Compliance;
  last_patched_at?: string;
  sla_alerted_at?: string;       // last daily SLA-breach alert forwarded to Wazuh
  reboot_alerted_at?: string;
  updated_at: string;
}

/** One installable update on one host (index wazuh-socblitz-patch-updates, id = `${agent}:${name}`). */
export interface PatchUpdate {
  id: string;
  agent_id: string;
  agent_name: string;
  os: OsFamily;
  name: string;                  // package name, or the WUA UpdateID on Windows
  title?: string;                // WUA title / macOS title
  kb?: string;
  current?: string;
  candidate?: string;
  security: boolean;
  source?: string;               // apt archive / yum repo / windows-update
  arch?: string;
  size?: number;
  categories?: string[];
  downloaded?: boolean;          // Windows: already in the WUA cache
  cves: string[];                // CVEs the vulnerability detector ties to this package on this host
  max_severity?: Severity;
  first_seen: string;
  last_seen: string;
  excluded?: boolean;            // pinned by an operator: never auto-selected
  excluded_by?: string;
  excluded_note?: string;
}

/** One CVE across the fleet (index wazuh-socblitz-patch-cves, id = CVE id). */
export interface CveSummary {
  id: string;
  severity: Severity;
  score?: number;
  cvss_version?: string;
  description?: string;
  reference?: string;
  published_at?: string;
  first_detected_at: string;     // earliest detected_at across hosts
  hosts: string[];               // agent ids
  host_names: string[];
  hosts_count: number;
  packages: string[];            // distinct package names
  fixable_hosts: number;         // hosts where an update for one of the packages is available
  sla_due_at?: string;           // first_detected_at + sla days
  overdue: boolean;
  under_evaluation?: boolean;
  synced_at: string;
  // threat intel
  kev?: boolean;                 // in the CISA Known Exploited Vulnerabilities catalog
  kev_added?: string;
  kev_due?: string;              // CISA BOD 22-01 due date
  kev_ransomware?: boolean;      // known use in ransomware campaigns
  kev_action?: string;
  epss?: number;                 // FIRST EPSS probability of exploitation in 30 days (0-1)
  epss_pct?: number;             // EPSS percentile (0-1)
  // prioritisation
  risk: number;                  // 0-100, explained in risk_factors
  risk_factors: string[];
  priority: Priority;
  max_criticality?: number;      // most critical affected asset
  // accuracy / lifecycle
  reboot_fix_hosts: number;      // hosts where a reboot into the installed kernel fixes it
  excepted_hosts: number;        // hosts with an active exception for it
  status: CveStatus;
  kev_alerted_at?: string;
  /** agent id -> first detection on that host (for MTTR) */
  host_detected?: Record<string, string>;
}

export type Priority = 'P1' | 'P2' | 'P3' | 'P4';
export const PRIORITIES: Priority[] = ['P1', 'P2', 'P3', 'P4'];
export type PriorityCounts = Record<Priority, number>;
export const zeroPrio = (): PriorityCounts => ({ P1: 0, P2: 0, P3: 0, P4: 0 });
export const PRIORITY_COLOR: Record<Priority, string> = { P1: '#bd271e', P2: '#e7664c', P3: '#d6bf57', P4: '#98a2b3' };
export const PRIORITY_LABEL: Record<Priority, string> = { P1: 'P1 · act now', P2: 'P2 · next window', P3: 'P3 · scheduled', P4: 'P4 · routine' };
export type CveStatus = 'open' | 'partially_excepted' | 'excepted';

export type ExceptionType = 'risk_accepted' | 'false_positive' | 'mitigated';
export const EXCEPTION_LABEL: Record<ExceptionType, string> = { risk_accepted: 'Risk accepted', false_positive: 'False positive', mitigated: 'Mitigated (compensating control)' };
/** An operator decision about a finding (index wazuh-socblitz-patch-exceptions). */
export interface FindingException {
  id: string;
  cve: string;
  agent_id?: string;             // empty = every host
  agent_name?: string;
  package?: string;              // empty = any package
  type: ExceptionType;
  reason: string;
  expires_at?: string;           // empty = permanent (false positives); risk acceptances should expire
  created_by: string;
  created_at: string;
  expired_alerted_at?: string;
}
export const exceptionActive = (e: FindingException, at = Date.now()) => !e.expires_at || Date.parse(e.expires_at) > at;

/** One fixed finding (index wazuh-socblitz-patch-remediations): a CVE that left a host. */
export interface Remediation {
  id: string;
  cve: string;
  agent_id: string;
  agent_name: string;
  severity: Severity;
  priority?: Priority;
  kev?: boolean;
  detected_at: string;
  fixed_at: string;
  days: number;
  within_sla: boolean;
}

/** One day of fleet posture (index wazuh-socblitz-patch-history, id = YYYY-MM-DD). */
export interface PostureSnapshot {
  id: string;
  ts: string;
  cves: SevCounts;
  priority: PriorityCounts;
  kev: number;
  overdue: number;
  findings: number;
  hosts: number;
  hosts_compliant: number;
  avg_score: number;
  fleet_risk: number;            // mean host risk
  excepted: number;
  inactive_kernel: number;
}

export interface Reports {
  window_days: number;
  mttr: Record<Severity, { count: number; avg_days: number; median_days: number; within_sla_pct: number }>;
  mttr_kev: { count: number; avg_days: number };
  remediated: number;
  aging: Array<{ bucket: string; Critical: number; High: number; Medium: number; Low: number }>;
  history: PostureSnapshot[];
  sla_open: { within: number; overdue: number };
  exceptions: { active: number; expiring_7d: number; expired: number; by_type: Record<ExceptionType, number> };
  intel: IntelStatus;
}

export interface IntelStatus {
  enabled: boolean;
  kev_updated_at?: string;
  kev_catalog_size?: number;
  kev_catalog_version?: string;
  epss_updated_at?: string;
  epss_model_date?: string;
  fleet_cves_with_epss?: number;
  last_error?: string;
}

/** A vulnerability row as the detector stores it (for host / CVE detail lists). */
export interface VulnRow {
  cve: string;
  severity: Severity;
  score?: number;
  agent_id: string;
  agent_name: string;
  package: string;
  version?: string;
  condition?: string;
  detected_at: string;
  published_at?: string;
  fix_available?: boolean;
  candidate?: string;
  /** installed-but-not-running kernel: not counted */
  inactive_kernel?: boolean;
  /** a reboot into the installed newer kernel removes it */
  fixed_by_reboot?: boolean;
  /** fixed version published by the vendor feed (from the condition) */
  fixed_version?: string;
  fix_esm?: boolean;
  exception?: ExceptionType;
  kev?: boolean;
  epss?: number;
  priority?: Priority;
  risk?: number;
}

export interface JobTargets { mode: 'all' | 'groups' | 'agents'; groups: string[]; agents: string[] }
export interface PatchSelection {
  mode: 'security' | 'all' | 'packages' | 'cves' | 'risk';
  packages: string[];            // package names (Linux/macOS) or UpdateIDs (Windows)
  cves: string[];                // resolved to packages per host at run time
  /** risk mode: install every update that fixes a CVE at this priority or higher (P1 = only P1) */
  min_priority?: Priority;
  /** risk mode: only updates fixing CISA KEV CVEs */
  kev_only?: boolean;
}

/** Staged rollout (test → pilot → broad): each ring runs after the previous one succeeded and soaked. */
export interface Rollout {
  enabled: boolean;
  rings: Array<{ name: string; targets: JobTargets }>;   // a ring with mode 'all' = every remaining host
  soak_hours: number;            // wait after a ring finishes before promoting
  min_success_pct: number;       // halt when fewer targets succeeded
  approve_tested_only: boolean;  // later rings install only what earlier rings installed successfully
}
export type RolloutStatus = 'running' | 'soaking' | 'halted' | 'done' | 'aborted';
export interface RolloutState {
  id: string;
  started_at: string;
  started_by: string;
  ring: number;                  // current ring index
  status: RolloutStatus;
  run_ids: string[];             // one per ring started
  covered_agents: string[];      // agents targeted so far (a later 'all' ring skips them)
  approved_packages: string[];   // installed successfully in earlier rings
  ring_finished_at?: string;
  promote_at?: string;
  message?: string;
  finished_at?: string;
}
export interface JobSchedule { type: 'manual' | 'once' | 'interval' | 'cron'; at?: string; every_hours?: number; cron?: string }
export type RebootPolicy = 'never' | 'if_required' | 'always';

export interface PatchJob {
  id: string;
  name: string;
  description: string;
  targets: JobTargets;
  selection: PatchSelection;
  reboot: RebootPolicy;
  schedule: JobSchedule;
  enabled: boolean;
  rollout?: Rollout;
  rollout_state?: RolloutState;
  created_at: string;
  updated_at: string;
  created_by: string;
  last_run_at?: string;
  last_run_status?: RunStatus;
  next_run_at?: string;
}

export type RunStatus = 'running' | 'success' | 'partial' | 'failed' | 'cancelled';
export type TargetState = 'pending' | 'running' | 'success' | 'failed' | 'skipped';
export type RunKind = 'patch' | 'scan' | 'reboot';

export interface RunTarget {
  agent_id: string;
  hostname: string;
  os: OsFamily;
  client_id?: string;
  flow_id?: string;
  state: TargetState;
  packages?: string[];           // what was asked for on this host
  installed?: Array<{ name: string; from?: string; to?: string }>;
  failed?: string[];
  reboot_required?: boolean;
  rebooted?: boolean;
  return_code?: number;
  log?: string;
  error?: string;
  started_at?: string;
  finished_at?: string;
}

export interface PatchRun {
  id: string;
  kind: RunKind;
  job_id: string;                // '' for ad-hoc
  job_name: string;
  ring?: number;                 // staged rollout ring index
  ring_name?: string;
  rollout_id?: string;
  selection?: PatchSelection;
  reboot?: RebootPolicy;
  trigger: 'manual' | 'schedule' | 'engine';
  started_by: string;
  started_at: string;
  finished_at?: string;
  status: RunStatus;
  targets_total: number;
  targets_done: number;
  targets_failed: number;
  installed_total: number;
  targets: RunTarget[];
}

export interface PatchSettings {
  id: 'settings';
  vuln_pattern: string;                  // wazuh-states-vulnerabilities-*
  scan_enabled: boolean;                 // periodic endpoint scans
  scan_interval_hours: number;
  scan_refresh_index: boolean;           // apt-get update / online WUA search before listing
  scan_timeout_seconds: number;
  apply_timeout_seconds: number;
  sync_interval_minutes: number;         // vulnerability index → summaries
  sla_days: Record<Severity, number>;    // days from detection to "overdue"
  compliance: { compliant: number; at_risk: number };  // score thresholds
  reboot_grace_days: number;             // alert when a reboot is pending longer than this
  default_reboot: RebootPolicy;
  excluded_packages: string[];           // never auto-selected anywhere (regex per entry)
  alert_to_wazuh: boolean;
  // accuracy
  ignore_inactive_kernels: boolean;      // findings on installed-but-not-running kernels are not counted
  // threat intel / prioritisation
  intel_enabled: boolean;                // CISA KEV + FIRST EPSS, refreshed daily
  kev_sla_days: number;                  // KEV CVEs get min(severity SLA, this)
  group_criticality: Record<string, number>;   // agent group -> 1..5 (default 3)
  exception_max_days: number;            // longest risk acceptance allowed (0 = unlimited)
  updated_at?: string;
  updated_by?: string;
}

export const DEFAULT_SETTINGS: PatchSettings = {
  id: 'settings',
  vuln_pattern: 'wazuh-states-vulnerabilities-*',
  scan_enabled: true,
  scan_interval_hours: 6,
  scan_refresh_index: true,
  scan_timeout_seconds: 900,
  apply_timeout_seconds: 3600,
  sync_interval_minutes: 30,
  sla_days: { Critical: 7, High: 14, Medium: 30, Low: 90, Untriaged: 60 },
  compliance: { compliant: 90, at_risk: 60 },
  reboot_grace_days: 3,
  default_reboot: 'if_required',
  excluded_packages: [],
  alert_to_wazuh: true,
  ignore_inactive_kernels: true,
  intel_enabled: true,
  kev_sla_days: 14,
  group_criticality: {},
  exception_max_days: 180,
};

export interface EngineStatus {
  forensics: boolean;            // socblitzForensics installed and Digital Forensics configured
  artifact_ok: boolean;
  artifact_error?: string;
  scheduler: boolean;
  vuln_pattern: string;
  syncing: boolean;
  last_sync?: string;
  last_sync_error?: string;
  last_sync_duration_ms?: number;
  next_sync?: string;
  scanning: boolean;
  scan_progress?: { done: number; total: number };
  last_scan?: string;
  last_scan_error?: string;
  next_scan?: string;
  hosts: number;
  can_write?: boolean;
}

export interface Overview {
  status: EngineStatus;
  hosts: number;
  hosts_scanned: number;
  compliance: Record<Compliance, number>;
  vulns: SevCounts;              // distinct CVEs by severity (fleet)
  vulns_overdue: number;
  vulns_fixable: number;
  updates_pending: number;       // host×update rows
  updates_security: number;
  hosts_with_security_updates: number;
  hosts_reboot_pending: number;
  worst_hosts: PatchHost[];
  top_cves: CveSummary[];
  top_packages: Array<{ name: string; hosts: number; cves: number; max_severity: Severity }>;
  recent_runs: PatchRun[];
  priority: PriorityCounts;      // distinct open CVEs by priority
  kev_cves: number;
  kev_hosts: number;
  fixed_by_reboot: number;       // host×CVE findings a reboot clears
  inactive_kernel: number;       // findings not counted (non-running kernels)
  fix_not_offered: number;
  excepted: number;
  fleet_risk: number;
  top_risks: CveSummary[];
  intel: IntelStatus;
  rollouts: Array<{ job_id: string; job_name: string; state: RolloutState; rings: number }>;
  trend: Array<{ ts: string; Critical: number; High: number; Medium: number; Low: number }>;  // detections by day
}

export interface HostDetail {
  host: PatchHost;
  updates: PatchUpdate[];
  vulns: VulnRow[];
  runs: PatchRun[];              // runs that touched this host
}

export interface CveDetail {
  cve: CveSummary;
  rows: VulnRow[];               // per host × package
}

export interface AgentOption { id: string; name: string; os: OsFamily; groups: string[]; status: string }

export const complianceOf = (score: number, t: PatchSettings['compliance']): Compliance =>
  score >= t.compliant ? 'compliant' : score >= t.at_risk ? 'at_risk' : 'non_compliant';

export const describeSelection = (s: PatchSelection): string =>
  s.mode === 'security' ? 'All security updates' : s.mode === 'all' ? 'Every available update' : s.mode === 'cves' ? `Fixes for ${s.cves.length} CVE(s)`
    : s.mode === 'risk' ? (s.kev_only ? 'Fixes for CISA KEV CVEs' : `Fixes for ${s.min_priority ?? 'P1'}${(s.min_priority ?? 'P1') === 'P1' ? '' : '+'} CVEs`) : `${s.packages.length} selected package(s)`;

// ---- risk model ---------------------------------------------------------

const SEV_BASE: Record<Severity, number> = { Critical: 9.5, High: 7.5, Medium: 5, Low: 2.5, Untriaged: 5 };

/**
 * CVE risk 0-100 (VPR / TruRisk style, but every point is explained):
 *   impact   CVSS base x 5                     (0-50; severity midpoint when the feed has no CVSS)
 *   threat   CISA KEV +30, ransomware use +5;  otherwise EPSS percentile: >=99% +22, >=95% +16, >=90% +12, >=80% +8, >=50% +3
 *   exposure most critical affected asset: (criticality - 3) x 5  (-10..+10), internet-facing +5
 * Priority: P1 = KEV or >= 80, P2 >= 60, P3 >= 45, P4 below.
 */
export function cveRisk(c: { severity: Severity; score?: number; kev?: boolean; kev_ransomware?: boolean; epss?: number; epss_pct?: number }, maxCrit = 3, internet = false): { risk: number; factors: string[]; priority: Priority } {
  const f: string[] = [];
  const cvss = typeof c.score === 'number' && c.score > 0 ? c.score : SEV_BASE[c.severity];
  let r = cvss * 5;
  f.push(`${typeof c.score === 'number' && c.score > 0 ? `CVSS ${c.score}` : `${c.severity} (no CVSS)`} → ${Math.round(r)}`);
  if (c.kev) {
    r += 30; f.push('CISA KEV: exploited in the wild +30');
    if (c.kev_ransomware) { r += 5; f.push('used in ransomware +5'); }
  } else if (typeof c.epss_pct === 'number') {
    const p = c.epss_pct;
    const add = p >= 0.99 ? 22 : p >= 0.95 ? 16 : p >= 0.9 ? 12 : p >= 0.8 ? 8 : p >= 0.5 ? 3 : 0;
    if (add) { r += add; f.push(`EPSS ${(100 * (c.epss ?? 0)).toFixed(1)}% (top ${(100 - p * 100).toFixed(p >= 0.99 ? 1 : 0)}%) +${add}`); }
    else f.push(`EPSS ${(100 * (c.epss ?? 0)).toFixed(2)}%: exploitation unlikely`);
  }
  const crit = Math.max(1, Math.min(5, Math.round(maxCrit)));
  if (crit !== 3) { r += (crit - 3) * 5; f.push(`asset criticality ${crit} ${crit > 3 ? '+' : '−'}${Math.abs(crit - 3) * 5}`); }
  if (internet) { r += 5; f.push('internet-facing asset +5'); }
  const risk = Math.max(0, Math.min(100, Math.round(r)));
  const priority: Priority = c.kev || risk >= 80 ? 'P1' : risk >= 60 ? 'P2' : risk >= 45 ? 'P3' : 'P4';
  return { risk, factors: f, priority };
}

export const prioRank = (p?: Priority) => (p ? PRIORITIES.indexOf(p) : 9);
export const describeTargets = (t: JobTargets): string =>
  t.mode === 'all' ? 'All agents' : t.mode === 'groups' ? `Groups: ${t.groups.join(', ') || '—'}` : `${t.agents.length} agent(s)`;
