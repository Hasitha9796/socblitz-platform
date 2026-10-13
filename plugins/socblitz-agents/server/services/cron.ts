/*
 * A 5-field cron matcher (minute hour day-of-month month day-of-week) —
 * enough for job schedules, without pulling a dependency into the
 * dashboard. Supports *, lists, ranges and steps; names for months and
 * weekdays; 0 or 7 for Sunday. Evaluated in the server's local time.
 */
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];
const DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];

function parseField(field: string, min: number, max: number, names: string[] = []): Set<number> {
  const out = new Set<number>();
  const norm = (t: string) => {
    const i = names.indexOf(t.toLowerCase());
    if (i >= 0) return i + min;
    if (!/^\d+$/.test(t)) throw new Error(`bad cron token "${t}"`);
    return Number(t);
  };
  for (const part of field.split(',')) {
    const [rangeStr, stepStr] = part.split('/');
    const step = stepStr ? Number(stepStr) : 1;
    if (!(step >= 1)) throw new Error(`bad cron step "${part}"`);
    let lo: number;
    let hi: number;
    if (rangeStr === '*' || rangeStr === '') {
      lo = min;
      hi = max;
    } else if (rangeStr.includes('-')) {
      const [a, b] = rangeStr.split('-');
      lo = norm(a);
      hi = norm(b);
    } else {
      lo = norm(rangeStr);
      hi = stepStr ? max : lo;
    }
    if (lo < min || hi > max || lo > hi) throw new Error(`cron value out of range "${part}"`);
    for (let v = lo; v <= hi; v += step) out.add(v);
  }
  return out;
}

export interface CronSpec {
  minute: Set<number>;
  hour: Set<number>;
  dom: Set<number>;
  month: Set<number>;
  dow: Set<number>;
  domAny: boolean;
  dowAny: boolean;
}

export function parseCron(expr: string): CronSpec {
  const f = expr.trim().split(/\s+/);
  if (f.length !== 5) throw new Error('cron needs 5 fields: minute hour day month weekday');
  const dow = parseField(f[4].replace(/7/g, '0'), 0, 6, DAYS);
  return {
    minute: parseField(f[0], 0, 59),
    hour: parseField(f[1], 0, 23),
    dom: parseField(f[2], 1, 31),
    month: parseField(f[3], 1, 12, MONTHS),
    dow,
    domAny: f[2] === '*',
    dowAny: f[4] === '*',
  };
}

export function cronMatches(spec: CronSpec, d: Date): boolean {
  if (!spec.minute.has(d.getMinutes()) || !spec.hour.has(d.getHours()) || !spec.month.has(d.getMonth() + 1)) return false;
  const domOk = spec.dom.has(d.getDate());
  const dowOk = spec.dow.has(d.getDay());
  // Standard cron: when both day fields are restricted, either may match.
  if (!spec.domAny && !spec.dowAny) return domOk || dowOk;
  return domOk && dowOk;
}

/** The first minute strictly after `from` that matches, or undefined within a year. */
export function cronNext(expr: string, from: Date = new Date()): Date | undefined {
  const spec = parseCron(expr);
  const d = new Date(from.getTime());
  d.setSeconds(0, 0);
  d.setMinutes(d.getMinutes() + 1);
  const limit = from.getTime() + 366 * 24 * 3600 * 1000;
  while (d.getTime() <= limit) {
    if (!spec.month.has(d.getMonth() + 1)) {
      d.setMonth(d.getMonth() + 1, 1);
      d.setHours(0, 0, 0, 0);
      continue;
    }
    const domOk = spec.dom.has(d.getDate());
    const dowOk = spec.dow.has(d.getDay());
    const dayOk = !spec.domAny && !spec.dowAny ? domOk || dowOk : domOk && dowOk;
    if (!dayOk) {
      d.setDate(d.getDate() + 1);
      d.setHours(0, 0, 0, 0);
      continue;
    }
    if (!spec.hour.has(d.getHours())) {
      d.setHours(d.getHours() + 1, 0, 0, 0);
      continue;
    }
    if (!spec.minute.has(d.getMinutes())) {
      d.setMinutes(d.getMinutes() + 1, 0, 0);
      continue;
    }
    return d;
  }
  return undefined;
}
