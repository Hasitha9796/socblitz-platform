export const APP_ID = 'socblitzUeba';
export const PLUGIN_NAME = 'UEBA';
export const API_BASE = '/api/socblitz_ueba';

export type EntityType = 'user' | 'host' | 'ip';
export const ENTITY_TYPES: EntityType[] = ['user', 'host', 'ip'];
export type Band = 'critical' | 'high' | 'medium' | 'low' | 'info';
export const BANDS: Band[] = ['critical', 'high', 'medium', 'low', 'info'];
export const BAND_COLOR: Record<Band, string> = { critical: '#bd271e', high: '#f5a700', medium: '#d6bf57', low: '#54b399', info: '#98a2b3' };

export interface RuleHit { id: string; description: string; level: number; count: number }

/** What the engine knows about one entity after a refresh (index wazuh-ueba-latest). */
export interface EntityScore {
  id: string;                 // `${type}:${name}`
  type: EntityType;
  name: string;               // normalised (lower-case, domain stripped)
  aliases: string[];          // spellings seen in the alerts (for exact-match queries)
  score: number;              // 0-100
  band: Band;
  raw: number;                // level-weighted, time-decayed alert mass
  bonus: Array<{ reason: string; points: number }>;
  alerts: number;             // alerts in the window
  alerts_24h: number;
  max_level: number;
  tactics: string[];
  by_level: Record<string, number>;
  top_rules: RuleHit[];
  related: string[];          // hosts for a user, users for a host, users for an ip
  countries: string[];
  auth_failed: number;
  auth_success: number;
  anomalies_open: number;
  first_seen: string;
  last_seen: string;
  computed_at: string;
  previous_band?: Band;
  watchlisted?: boolean;
}

export interface ScoreSnapshot { id: string; entity_id: string; type: EntityType; name: string; score: number; band: Band; alerts: number; computed_at: string }

export type AnomalyKind =
  | 'new_country' | 'new_asn' | 'new_country_org' | 'impossible_travel' | 'privileged_abroad' | 'blocked_country' | 'anonymizer'
  | 'new_host_for_user' | 'new_user_on_host' | 'unusual_hour' | 'volume_spike' | 'new_rule_for_entity';
export const ANOMALY_KINDS: AnomalyKind[] = [
  'impossible_travel', 'privileged_abroad', 'blocked_country', 'new_country', 'new_country_org', 'new_asn', 'anonymizer',
  'new_host_for_user', 'new_user_on_host', 'unusual_hour', 'volume_spike', 'new_rule_for_entity',
];
export const ANOMALY_LABEL: Record<AnomalyKind, string> = {
  impossible_travel: 'Impossible travel', privileged_abroad: 'Privileged login from abroad', blocked_country: 'Blocked country',
  new_country: 'New country for user', new_country_org: 'First login ever from country', new_asn: 'New network for user',
  anonymizer: 'VPN / hosting network', new_host_for_user: 'New host for user', new_user_on_host: 'New user on host',
  unusual_hour: 'Unusual hour', volume_spike: 'Alert volume spike', new_rule_for_entity: 'New detection for entity',
};
export type Severity = 'high' | 'medium' | 'low';

export interface Anomaly {
  id: string;
  entity_type: EntityType;
  entity: string;
  kind: AnomalyKind;
  severity: Severity;
  timestamp: string;
  summary: string;
  evidence: Record<string, any>;
  status: 'open' | 'acknowledged';
  acknowledged_by?: string;
  acknowledged_at?: string;
  forwarded?: boolean;
}

export interface WatchlistEntry { id: string; entity_type: EntityType; entity: string; note: string; added_by: string; added_at: string }

export interface UebaSettings {
  id: 'settings';
  window_days: number;        // scoring window
  baseline_days: number;      // behaviour baseline
  half_life_days: number;     // decay of alert mass
  k: number;                  // normalisation constant: score = 100*(1-exp(-mass/k))
  min_level: number;          // alerts below this level are ignored
  bands: { critical: number; high: number; medium: number; low: number };
  alert_to_wazuh: boolean;
  alert_bands: Band[];        // bands whose (upward) change is forwarded
  alert_anomaly_severity: Severity[];
  ignore_users: string[];
  privileged_users_regex: string;
  refresh_minutes: number;
  updated_at?: string;
  updated_by?: string;
}

export const DEFAULT_SETTINGS: UebaSettings = {
  id: 'settings',
  window_days: 7,
  baseline_days: 30,
  half_life_days: 3,
  k: 60,
  min_level: 3,
  bands: { critical: 80, high: 60, medium: 35, low: 15 },
  alert_to_wazuh: true,
  alert_bands: ['critical', 'high'],
  alert_anomaly_severity: ['high', 'medium'],
  ignore_users: ['-', 'system', 'local service', 'network service', 'anonymous logon', 'unknown', 'n/a', 'null', 'dwm', 'umfd', 'window manager'],
  privileged_users_regex: '^(root|administrator|administrador|admin|sa|sysadmin|superuser|.*admin.*|.*_adm|.*-adm)$',
  refresh_minutes: 15,
};

export interface EngineStatus {
  scheduler: boolean;
  running: boolean;
  last_refresh?: string;
  last_duration_ms?: number;
  last_error?: string;
  next_refresh?: string;
  alerts_pattern: string;
  entities: number;
  can_write?: boolean;
}

export interface Overview {
  status: EngineStatus;
  entities: Record<EntityType, number>;
  bands: Record<Band, number>;
  anomalies_24h: number;
  anomalies_by_kind: Partial<Record<AnomalyKind, number>>;
  top: Record<EntityType, EntityScore[]>;
  recent_anomalies: Anomaly[];
  watchlist_hits: EntityScore[];
  trend: Array<{ ts: string; critical: number; high: number; medium: number; low: number }>;
}

export interface EntityDetail {
  entity: EntityScore;
  trend: ScoreSnapshot[];
  anomalies: Anomaly[];
  alerts: Array<{ timestamp: string; rule_id: string; description: string; level: number; agent: string; groups: string[]; tactic?: string; srcip?: string; user?: string; country?: string }>;
  hourly: number[];           // alerts per hour of day in the window
  daily: Array<{ ts: string; count: number; max_level: number }>;
  watchlist?: WatchlistEntry;
}

export const bandOf = (score: number, b: UebaSettings['bands']): Band =>
  score >= b.critical ? 'critical' : score >= b.high ? 'high' : score >= b.medium ? 'medium' : score >= b.low ? 'low' : 'info';
