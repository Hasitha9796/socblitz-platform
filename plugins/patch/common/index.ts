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
}

export interface JobTargets { mode: 'all' | 'groups' | 'agents'; groups: string[]; agents: string[] }
export interface PatchSelection {
  mode: 'security' | 'all' | 'packages' | 'cves';
  packages: string[];            // package names (Linux/macOS) or UpdateIDs (Windows)
  cves: string[];                // resolved to packages per host at run time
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
  s.mode === 'security' ? 'All security updates' : s.mode === 'all' ? 'Every available update' : s.mode === 'cves' ? `Fixes for ${s.cves.length} CVE(s)` : `${s.packages.length} selected package(s)`;
export const describeTargets = (t: JobTargets): string =>
  t.mode === 'all' ? 'All agents' : t.mode === 'groups' ? `Groups: ${t.groups.join(', ') || '—'}` : `${t.agents.length} agent(s)`;
