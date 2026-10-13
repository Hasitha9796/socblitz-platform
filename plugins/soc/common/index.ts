export const PLUGIN_ID = 'socblitzSoc';
export const APP_ID = 'socblitz-soc';
export const PLUGIN_NAME = 'SOC Overview';
export const API_BASE = '/api/socblitz_soc';
export const NAV_CATEGORY = { id: 'socblitz_soc', label: 'SOC', euiIconType: 'securityAnalyticsApp' as const, order: 1 };

export const RANGES = ['1h', '6h', '24h', '7d'] as const;
export type Range = typeof RANGES[number];

/** Wazuh rule levels folded into four bands (0-3 / 4-7 / 8-11 / 12-15). */
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];
export const severityOf = (level: number): Severity => (level >= 12 ? 'critical' : level >= 8 ? 'high' : level >= 4 ? 'medium' : 'low');

/** ATT&CK enterprise tactics in matrix order, with the short column labels. */
export const TACTICS: Array<{ name: string; short: string }> = [
  { name: 'Reconnaissance', short: 'Recon' },
  { name: 'Resource Development', short: 'Res dev' },
  { name: 'Initial Access', short: 'Init access' },
  { name: 'Execution', short: 'Execution' },
  { name: 'Persistence', short: 'Persist' },
  { name: 'Privilege Escalation', short: 'Priv esc' },
  { name: 'Defense Evasion', short: 'Def evasion' },
  { name: 'Credential Access', short: 'Cred access' },
  { name: 'Discovery', short: 'Discovery' },
  { name: 'Lateral Movement', short: 'Lateral' },
  { name: 'Collection', short: 'Collect' },
  { name: 'Command and Control', short: 'C2' },
  { name: 'Exfiltration', short: 'Exfil' },
  { name: 'Impact', short: 'Impact' },
];

export type HealthStatus = 'ok' | 'warn' | 'down';
export interface HealthItem { id: string; label: string; status: HealthStatus; detail: string }

export interface Source {
  ip: string;
  count: number;
  max_level: number;
  internal: boolean;
  lat?: number;
  lon?: number;
  city?: string;
  country?: string;
}

export interface TimeBucket { t: number; total: number; low: number; medium: number; high: number; critical: number }

export interface MitreCell { id: string; name: string; count: number; max_level: number }
export interface MitreColumn { name: string; short: string; count: number; techniques: MitreCell[] }

export interface Overview {
  generated_at: string;
  range: Range;
  pattern: string;
  hq: { lat: number; lon: number; label: string };
  kpis: {
    per_minute: number[];        // last 30 minutes, oldest first
    rate: number;                // alerts in the last complete minute
    total: number;               // alerts in range
    by_severity: Record<Severity, number>;
    sources: number;             // distinct source IPs in range
    agents_hit: number;          // distinct agents with alerts in range
    open_cases: number | null;   // null = case management not installed / unreadable
    stored: number;              // all alerts in the index pattern
    agents: { active: number; total: number; disconnected: number } | null;
  };
  health: HealthItem[];
  timeline: { interval: string; buckets: TimeBucket[] };
  sources: Source[];
  geo: { located: number; unknown: number; internal: number };
  mitre: { tactics: MitreColumn[]; techniques: number; tactics_hit: number; alerts: number };
}

export interface StreamItem {
  id: string;
  index: string;
  timestamp: string;
  level: number;
  rule_id: string;
  description: string;
  groups: string[];
  srcip?: string;
  target?: string;
  agent?: string;
  mitre: string[];
}

export interface Stream { items: StreamItem[]; rate: number }
