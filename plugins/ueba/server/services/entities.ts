/*
 * Where entities come from in a Wazuh alert, and how their names are
 * normalised so "DOMAIN\Alice", "alice@corp.local" and "Alice" are one user.
 */
import type { EntityType } from '../../common';

/** Alert fields carrying a user name, in the order they are trusted. */
export const USER_FIELDS = [
  'data.dstuser', 'data.srcuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName',
  'data.aws.userIdentity.userName', 'data.office365.UserId', 'data.okta.actor.alternateId', 'data.user', 'data.audit.auid',
];
export const HOST_FIELDS = ['agent.name'];
export const IP_FIELDS = ['data.srcip'];

export const FIELDS: Record<EntityType, string[]> = { user: USER_FIELDS, host: HOST_FIELDS, ip: IP_FIELDS };

const PRIVATE_CIDRS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10', '::1/128'];

/** Query fragment excluding private/loopback source addresses (ip-typed field). */
export const publicIpFilter = (field = 'data.srcip') => ({
  bool: { filter: [{ exists: { field } }], must_not: PRIVATE_CIDRS.map((cidr) => ({ term: { [field]: cidr } })) },
});

export function normalizeUser(raw: string): string {
  let u = String(raw ?? '').trim().toLowerCase();
  if (!u) return '';
  if (u.includes('\\')) u = u.slice(u.lastIndexOf('\\') + 1);   // DOMAIN\user
  if (u.includes('@') && !u.startsWith('@')) u = u.slice(0, u.indexOf('@')); // user@domain (upn) — keep the account part
  u = u.replace(/^"+|"+$/g, '');
  return u;
}

/** True for names that are not people (machine accounts, session managers…) or in the ignore list. */
export function isNoiseUser(name: string, ignore: string[]): boolean {
  if (!name || name.length > 128) return true;
  if (name.endsWith('$')) return true;                  // AD machine accounts
  if (/^(dwm|umfd)-\d+$/.test(name)) return true;       // Windows session managers
  if (/^s-1-\d+(-\d+)*$/.test(name)) return true;       // raw SIDs
  if (/^(nt authority|nt service|font driver host|window manager)\\?/.test(name)) return true;
  return ignore.includes(name);
}

export const normalizeHost = (raw: string) => String(raw ?? '').trim().toLowerCase();

export function normalize(type: EntityType, raw: string): string {
  return type === 'user' ? normalizeUser(raw) : type === 'host' ? normalizeHost(raw) : String(raw ?? '').trim();
}

/** OpenSearch query matching one entity across all its fields/aliases. */
export function entityQuery(type: EntityType, aliases: string[]): any {
  const values = aliases.length ? aliases : [];
  return { bool: { should: FIELDS[type].map((f) => ({ terms: { [f]: values } })), minimum_should_match: 1 } };
}

export const entityId = (type: EntityType, name: string) => `${type}:${name}`;
