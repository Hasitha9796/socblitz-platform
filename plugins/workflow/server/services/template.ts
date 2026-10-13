/*
 * The small expression language used in step parameters:
 *
 *   {{alert.data.srcip}}                         path into the run context
 *   {{alert.data.srcip || alert.data.win.eventdata.ipAddress}}   first non-empty
 *   {{steps.geo.country || "unknown"}}           string literal fallback
 *   {{alert | json}}   {{x | lower}}   {{x | upper}}   {{list | join}}   {{list | first}}
 *
 * Context: alert, workflow {id,name}, run {id,mode}, steps.<id>.<output>,
 * vars.<name>, case {id, case_number}, now.
 * Nothing is evaluated as code - paths and literals only.
 */
import type { ConditionRule } from '../../common';

export type Ctx = Record<string, any>;

const empty = (v: any) => v === undefined || v === null || v === '' || (Array.isArray(v) && v.length === 0);

export function getPath(ctx: Ctx, path: string): any {
  let cur: any = ctx;
  for (const raw of path.split('.')) {
    if (cur === undefined || cur === null) return undefined;
    const m = raw.match(/^([^[\]]*)((?:\[\d+\])*)$/);
    if (!m) return undefined;
    if (m[1]) cur = cur[m[1]];
    for (const idx of m[2].match(/\d+/g) ?? []) {
      if (cur === undefined || cur === null) return undefined;
      cur = cur[Number(idx)];
    }
  }
  return cur;
}

function evalAlternatives(expr: string, ctx: Ctx): any {
  for (const alt of expr.split('||').map((s) => s.trim())) {
    if (!alt) continue;
    const lit = alt.match(/^"(.*)"$/) ?? alt.match(/^'(.*)'$/);
    const v = lit ? lit[1] : /^-?\d+(\.\d+)?$/.test(alt) ? alt : getPath(ctx, alt);
    if (!empty(v)) return v;
  }
  return undefined;
}

function applyFilter(v: any, filter: string): any {
  switch (filter.trim()) {
    case 'json': return JSON.stringify(v ?? null);
    case 'lower': return v === undefined || v === null ? v : String(v).toLowerCase();
    case 'upper': return v === undefined || v === null ? v : String(v).toUpperCase();
    case 'join': return Array.isArray(v) ? v.join(', ') : v;
    case 'first': return Array.isArray(v) ? v[0] : v;
    case 'count': return Array.isArray(v) ? v.length : v === undefined || v === null ? 0 : 1;
    default: return v;
  }
}

const stringify = (v: any): string => {
  if (v === undefined || v === null) return '';
  if (Array.isArray(v)) return v.map(stringify).join(', ');
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
};

/** Evaluate one {{…}} body to a value (not stringified). */
export function evaluate(body: string, ctx: Ctx): any {
  // split filters on single "|" (not the "||" of alternatives)
  const parts = body.split(/(?<!\|)\|(?!\|)/);
  let v = evalAlternatives(parts[0], ctx);
  for (const f of parts.slice(1)) v = applyFilter(v, f);
  return v;
}

/**
 * Render a string. A string that is exactly one {{…}} keeps the value's type
 * (so a number stays a number); otherwise everything is interpolated as text.
 */
export function render(tpl: string, ctx: Ctx): any {
  if (typeof tpl !== 'string' || !tpl.includes('{{')) return tpl;
  // exactly ONE {{…}} and nothing else ("{{a}}:{{b}}" must interpolate, not evaluate "a}}:{{b")
  const whole = tpl.match(/^\s*\{\{((?:(?!\{\{|\}\})[\s\S])+)\}\}\s*$/);
  if (whole) return evaluate(whole[1], ctx);
  return tpl.replace(/\{\{([\s\S]+?)\}\}/g, (_, body) => stringify(evaluate(body, ctx)));
}
export const renderText = (tpl: any, ctx: Ctx): string => stringify(render(tpl, ctx));

/** Render every string inside params (objects, arrays) recursively. */
export function renderDeep<T>(value: T, ctx: Ctx): T {
  if (typeof value === 'string') return render(value, ctx) as any;
  if (Array.isArray(value)) return value.map((v) => renderDeep(v, ctx)) as any;
  if (value && typeof value === 'object') {
    const out: any = {};
    for (const [k, v] of Object.entries(value as any)) out[k] = renderDeep(v, ctx);
    return out;
  }
  return value;
}

// ------------------------------------------------------------ IP helpers

const v4 = (ip: string): number | undefined => {
  const m = ip.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return undefined;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return undefined;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
};
export const isIp = (s: string) => v4(s) !== undefined || /^[0-9a-f:]+$/i.test(s.trim()) && s.includes(':');

export function inCidr(ip: string, cidr: string): boolean {
  const [net, bitsRaw] = cidr.trim().split('/');
  const a = v4(ip);
  const b = v4(net);
  if (a === undefined || b === undefined) return ip.trim().toLowerCase() === net.toLowerCase(); // v6: exact
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '100.64.0.0/10', '0.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4'];
export function isPrivateIp(ip: string): boolean {
  const s = ip.trim().toLowerCase();
  if (v4(s) !== undefined) return PRIVATE.some((c) => inCidr(s, c));
  return s === '::1' || s.startsWith('fe80:') || s.startsWith('fc') || s.startsWith('fd');
}
export const isPublicIp = (ip: string) => isIp(ip) && !isPrivateIp(ip);

// ------------------------------------------------------------ conditions

const num = (v: any) => (v === '' || v === undefined || v === null || isNaN(Number(v)) ? undefined : Number(v));

export function testRule(rule: ConditionRule, ctx: Ctx): { ok: boolean; left: any; right: any } {
  const left = render(rule.left ?? '', ctx);
  const right = render(rule.right ?? '', ctx);
  const l = left === undefined || left === null ? '' : String(Array.isArray(left) ? left.join(',') : left);
  const r = right === undefined || right === null ? '' : String(right);
  let ok = false;
  switch (rule.op) {
    case 'equals': ok = l.toLowerCase() === r.toLowerCase(); break;
    case 'not_equals': ok = l.toLowerCase() !== r.toLowerCase(); break;
    case 'contains': ok = l.toLowerCase().includes(r.toLowerCase()); break;
    case 'not_contains': ok = !l.toLowerCase().includes(r.toLowerCase()); break;
    case 'matches': try { ok = new RegExp(r, 'i').test(l); } catch { ok = false; } break;
    case 'in_list': ok = r.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean).includes(l.toLowerCase()); break;
    case 'gt': ok = num(l) !== undefined && num(r) !== undefined && num(l)! > num(r)!; break;
    case 'gte': ok = num(l) !== undefined && num(r) !== undefined && num(l)! >= num(r)!; break;
    case 'lt': ok = num(l) !== undefined && num(r) !== undefined && num(l)! < num(r)!; break;
    case 'lte': ok = num(l) !== undefined && num(r) !== undefined && num(l)! <= num(r)!; break;
    case 'exists': ok = l !== ''; break;
    case 'not_exists': ok = l === ''; break;
    case 'public_ip': ok = isPublicIp(l); break;
    case 'private_ip': ok = isIp(l) && isPrivateIp(l); break;
  }
  return { ok, left: l, right: r };
}
