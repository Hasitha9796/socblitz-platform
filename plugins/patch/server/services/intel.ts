/*
 * Threat intelligence for prioritisation — the two public feeds every
 * commercial risk score (Qualys TruRisk, Tenable VPR, Rapid7 Active Risk)
 * builds on:
 *
 *   CISA KEV   Known Exploited Vulnerabilities catalog (~1.5k CVEs, JSON, 2 MB):
 *              exploited in the wild, with CISA's remediation due date and
 *              whether ransomware crews use it.
 *   FIRST EPSS Exploit Prediction Scoring System (every published CVE,
 *              gzipped CSV, ~3 MB): probability of exploitation in the next
 *              30 days and its percentile. Published daily.
 *
 * KEV is small and kept whole in memory. EPSS is streamed and only the CVEs
 * present in the fleet are kept. Both are refreshed once a day; the fleet
 * subset is persisted to wazuh-socblitz-patch-intel so a restart (or a box that
 * temporarily lost internet access) still has scores.
 */
import * as https from 'https';
import * as zlib from 'zlib';
import * as readline from 'readline';
import type { Logger } from '../../../../src/core/server';
import type { IntelStatus } from '../../common';
import { Store, INDEX } from './store';

export const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
export const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';
const DAY = 86400000;
const HOUR = 3600000;

export interface IntelDoc {
  id: string;
  kev?: boolean;
  kev_added?: string;
  kev_due?: string;
  kev_ransomware?: boolean;
  kev_name?: string;
  kev_action?: string;
  kev_vendor?: string;
  kev_product?: string;
  epss?: number;
  epss_pct?: number;
  epss_date?: string;
  checked_at: string;
}

interface KevEntry { added?: string; due?: string; ransomware: boolean; name?: string; action?: string; vendor?: string; product?: string }

function get(url: string, redirects = 4): Promise<import('http').IncomingMessage> {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { headers: { 'User-Agent': 'socblitz-patch/1.1 (vulnerability prioritisation)', Accept: '*/*' }, timeout: 60000 }, (res) => {
      const code = res.statusCode ?? 0;
      if (code >= 300 && code < 400 && res.headers.location && redirects > 0) {
        res.resume();
        resolve(get(new URL(res.headers.location, url).toString(), redirects - 1));
        return;
      }
      if (code !== 200) { res.resume(); reject(new Error(`GET ${url}: HTTP ${code}`)); return; }
      resolve(res);
    });
    req.on('timeout', () => req.destroy(new Error(`GET ${url}: timed out`)));
    req.on('error', reject);
  });
}

async function getText(url: string, maxBytes = 50 * 1024 * 1024): Promise<string> {
  const res = await get(url);
  const chunks: Buffer[] = [];
  let n = 0;
  for await (const c of res as any as AsyncIterable<Buffer>) {
    n += c.length;
    if (n > maxBytes) { res.destroy(); throw new Error(`GET ${url}: response larger than ${maxBytes} bytes`); }
    chunks.push(c);
  }
  return Buffer.concat(chunks).toString('utf8');
}

const isoDay = (d?: string) => (d && /^\d{4}-\d{2}-\d{2}/.test(d) ? `${d.slice(0, 10)}T00:00:00.000Z` : undefined);

export class IntelService {
  private kev?: Map<string, KevEntry>;
  private docs = new Map<string, IntelDoc>();
  private loaded = false;
  private st: IntelStatus = { enabled: true };
  private refreshing = false;

  constructor(private readonly store: Store, private readonly logger: Logger) {}

  status(): IntelStatus { return { ...this.st }; }

  get(cve: string): IntelDoc | undefined { return this.docs.get(cve); }

  /** Read the persisted fleet subset + feed state once. */
  private async load() {
    if (this.loaded) return;
    this.loaded = true;
    try {
      const saved = await this.store.get<IntelStatus & { id: string }>(INDEX.settings, 'intel-status');
      if (saved) { const { id, ...rest } = saved as any; this.st = { ...this.st, ...rest }; }
      for (const d of await this.store.all<IntelDoc>(INDEX.intel, { match_all: {} })) this.docs.set(d.id, d);
    } catch (e: any) {
      this.logger.warn(`socblitzPatch: could not load threat intel: ${e?.message ?? e}`);
    }
  }

  private async saveStatus() {
    await this.store.put(INDEX.settings, { id: 'intel-status', ...this.st } as any, false).catch(() => undefined);
  }

  private async fetchKev(): Promise<Map<string, KevEntry>> {
    const doc = JSON.parse(await getText(KEV_URL));
    const list: any[] = Array.isArray(doc?.vulnerabilities) ? doc.vulnerabilities : [];
    if (!list.length) throw new Error('KEV catalog is empty or not in the expected format');
    const m = new Map<string, KevEntry>();
    for (const v of list) {
      const id = String(v.cveID ?? '').trim().toUpperCase();
      if (!/^CVE-\d{4}-\d+$/.test(id)) continue;
      m.set(id, {
        added: isoDay(v.dateAdded), due: isoDay(v.dueDate), ransomware: String(v.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known',
        name: v.vulnerabilityName ? String(v.vulnerabilityName).slice(0, 300) : undefined, action: v.requiredAction ? String(v.requiredAction).slice(0, 1000) : undefined,
        vendor: v.vendorProject ? String(v.vendorProject) : undefined, product: v.product ? String(v.product) : undefined,
      });
    }
    this.st.kev_catalog_size = m.size;
    this.st.kev_catalog_version = doc.catalogVersion ? String(doc.catalogVersion) : undefined;
    this.st.kev_updated_at = new Date().toISOString();
    return m;
  }

  /** Stream the EPSS CSV, keeping only the given CVEs. */
  private async fetchEpss(want: Set<string>): Promise<Map<string, { epss: number; pct: number }>> {
    const res = await get(EPSS_URL);
    const gunzip = res.pipe(zlib.createGunzip());
    const rl = readline.createInterface({ input: gunzip, crlfDelay: Infinity });
    const out = new Map<string, { epss: number; pct: number }>();
    let rows = 0;
    let modelDate: string | undefined;
    for await (const line of rl) {
      if (line.startsWith('#')) { const m = /score_date:(\d{4}-\d{2}-\d{2})/.exec(line); if (m) modelDate = m[1]; continue; }
      if (line.startsWith('cve,')) continue;
      rows++;
      const i = line.indexOf(',');
      if (i < 0) continue;
      const id = line.slice(0, i);
      if (!want.has(id)) continue;
      const [e, p] = line.slice(i + 1).split(',');
      const epss = Number(e); const pct = Number(p);
      if (Number.isFinite(epss) && Number.isFinite(pct)) out.set(id, { epss, pct });
    }
    if (rows < 1000) throw new Error(`EPSS feed looks truncated (${rows} rows)`);
    this.st.epss_model_date = modelDate;
    this.st.epss_updated_at = new Date().toISOString();
    return out;
  }

  /**
   * Make sure every fleet CVE has intel. Downloads at most once a day, or
   * hourly while new CVEs keep appearing without EPSS. Never throws: a box
   * without internet keeps the last persisted values and says so.
   */
  async refresh(fleet: Set<string>, enabled: boolean, force = false): Promise<void> {
    await this.load();
    this.st.enabled = enabled;
    if (!enabled || this.refreshing) return;
    this.refreshing = true;
    try {
      const nowMs = Date.now();
      const kevAge = this.st.kev_updated_at ? nowMs - Date.parse(this.st.kev_updated_at) : Infinity;
      const epssAge = this.st.epss_updated_at ? nowMs - Date.parse(this.st.epss_updated_at) : Infinity;
      const unchecked = [...fleet].filter((c) => !this.docs.has(c));
      const errors: string[] = [];
      if (!this.kev || kevAge > DAY || force) {
        try { this.kev = await this.fetchKev(); } catch (e: any) { errors.push(`KEV: ${e?.message ?? e}`); }
      }
      let epss: Map<string, { epss: number; pct: number }> | undefined;
      if (epssAge > DAY || force || (unchecked.length && epssAge > HOUR)) {
        try { epss = await this.fetchEpss(fleet); } catch (e: any) { errors.push(`EPSS: ${e?.message ?? e}`); }
      }
      // nothing new to write unless a feed was read
      if (!this.kev && !epss) { this.st.last_error = errors.join(' | ') || undefined; return; }
      const ts = new Date().toISOString();
      const changed: IntelDoc[] = [];
      for (const id of fleet) {
        const prev = this.docs.get(id);
        const k = this.kev?.get(id);
        const e = epss?.get(id);
        const next: IntelDoc = {
          id, checked_at: ts,
          ...(this.kev
            ? (k ? { kev: true, kev_added: k.added, kev_due: k.due, kev_ransomware: k.ransomware, kev_name: k.name, kev_action: k.action, kev_vendor: k.vendor, kev_product: k.product } : { kev: false })
            : { kev: prev?.kev, kev_added: prev?.kev_added, kev_due: prev?.kev_due, kev_ransomware: prev?.kev_ransomware, kev_name: prev?.kev_name, kev_action: prev?.kev_action, kev_vendor: prev?.kev_vendor, kev_product: prev?.kev_product }),
          ...(epss ? (e ? { epss: e.epss, epss_pct: e.pct, epss_date: this.st.epss_model_date } : {}) : { epss: prev?.epss, epss_pct: prev?.epss_pct, epss_date: prev?.epss_date }),
        };
        const same = prev && prev.kev === next.kev && prev.epss === next.epss && prev.epss_pct === next.epss_pct && prev.kev_due === next.kev_due;
        this.docs.set(id, next);
        if (!same) changed.push(next);
      }
      if (changed.length) await this.store.bulk(INDEX.intel, changed);
      this.st.fleet_cves_with_epss = [...fleet].filter((c) => typeof this.docs.get(c)?.epss === 'number').length;
      this.st.last_error = errors.join(' | ') || undefined;
      if (errors.length) this.logger.warn(`socblitzPatch: threat intel refresh: ${this.st.last_error}`);
      else this.logger.info(`socblitzPatch: threat intel refreshed — KEV ${this.st.kev_catalog_size ?? '?'} entries, EPSS for ${this.st.fleet_cves_with_epss}/${fleet.size} fleet CVEs, ${changed.length} changed`);
    } finally {
      this.refreshing = false;
      await this.saveStatus();
    }
  }
}
