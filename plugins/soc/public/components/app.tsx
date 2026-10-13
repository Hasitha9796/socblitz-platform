import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Overview, Range, RANGES } from '../../common';
import type { SocApi } from '../services/api';
import type { Links } from '../services/links';
import { AttackMap } from './attack_map';
import { Mitre, TopIps } from './panels';
import { LiveStream } from './stream';
import { fmt, SEV_COLOR, SocStyles } from './styles';
import { Timeline } from './timeline';

const REFRESH_MS = 30000;
const RANGE_FROM: Record<Range, string> = { '1h': 'now-1h', '6h': 'now-6h', '24h': 'now-24h', '7d': 'now-7d' };

const loadRange = (): Range => {
  try {
    const r = window.localStorage.getItem('socblitzSoc.range') as Range | null;
    return r && (RANGES as readonly string[]).includes(r) ? r : '24h';
  } catch { return '24h'; }
};

const Spark = ({ values }: { values: number[] }) => {
  const W = 120;
  const H = 30;
  if (values.length < 2) return <svg width={W} height={H} />;
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * W).toFixed(1)},${(H - 2 - (v / max) * (H - 4)).toFixed(1)}`);
  return (
    <svg width={W} height={H} aria-hidden>
      <polyline points={`0,${H} ${pts.join(' ')} ${W},${H}`} fill="rgba(34,195,238,.12)" stroke="none" />
      <polyline points={pts.join(' ')} fill="none" stroke="var(--accent)" strokeWidth={1.5} />
    </svg>
  );
};

const Clock = () => {
  const [now, setNow] = useState(new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t); }, []);
  const off = -now.getTimezoneOffset() / 60;
  return (
    <div className="soc-clock">
      <b>{now.toLocaleTimeString([], { hour12: false })}</b>
      <span>{now.toLocaleDateString([], { day: '2-digit', month: 'short' }).toUpperCase()} · UTC{off >= 0 ? '+' : ''}{off}</span>
    </div>
  );
};

const Kpi = ({ label, children, title, wide }: { label: string; children: React.ReactNode; title?: string; wide?: boolean }) => (
  <div className={`soc-kpi ${wide ? 'wide' : ''}`} title={title}>
    <div className="soc-kpi-label">{label}</div>
    {children}
  </div>
);

export const SocApp = ({ api, links }: { api: SocApi; links: Links }) => {
  const [range, setRange] = useState<Range>(loadRange);
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  // Fill the window below the dashboard header, whatever its size, so a big
  // or maximised browser never shows an empty strip under the console.
  const [minHeight, setMinHeight] = useState<number | undefined>();
  useEffect(() => {
    const fit = () => {
      if (!root.current || document.fullscreenElement) return setMinHeight(undefined);
      const top = root.current.getBoundingClientRect().top + window.scrollY;
      setMinHeight(Math.max(0, Math.floor(window.innerHeight - top)));
    };
    fit();
    window.addEventListener('resize', fit);
    document.addEventListener('fullscreenchange', fit);
    return () => { window.removeEventListener('resize', fit); document.removeEventListener('fullscreenchange', fit); };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try { setData(await api.overview(range)); setError(null); } catch (e: any) { setError(e?.message ?? String(e)); } finally { setLoading(false); }
  }, [api, range]);

  useEffect(() => {
    load();
    const t = setInterval(load, REFRESH_MS);
    return () => clearInterval(t);
  }, [load]);

  const pickRange = (r: Range) => {
    setRange(r);
    try { window.localStorage.setItem('socblitzSoc.range', r); } catch { /* private mode */ }
  };

  const discover = useCallback(
    (kql: string, from?: string) => { if (data) links.discover(data.pattern, kql, from ?? RANGE_FROM[range]); },
    [data, links, range]
  );
  const onSource = (ips: string[]) => discover(ips.map((ip) => `data.srcip:"${ip}"`).join(' or '));
  const onTechnique = (id: string) => discover(`rule.mitre.id:"${id}"`);

  const fullscreen = () => {
    if (document.fullscreenElement) document.exitFullscreen();
    else root.current?.requestFullscreen?.();
  };

  const k = data?.kpis;
  const stale = !!error || !data || Date.now() - new Date(data.generated_at).getTime() > 2 * REFRESH_MS;

  return (
    <div className="socblitzSoc" ref={root} style={{ minHeight }}>
      <SocStyles />
      <div className="soc-strip">
        <div className="soc-brand">
          <div className="soc-brand-ring" />
          <div><b>SOCBLITZ</b><span>SOC CONSOLE</span></div>
        </div>
        <div className="soc-kpis">
        <Kpi label="Alerts / min" title="Alerts in the last complete minute; sparkline = last 30 minutes">
          <div className="soc-kpi-rate">
            <div className="soc-kpi-value">{fmt(k?.rate)}</div>
            <Spark values={k?.per_minute ?? []} />
          </div>
        </Kpi>
        <Kpi label={`Alerts · ${range}`}><div className="soc-kpi-value">{fmt(k?.total)}</div></Kpi>
        <Kpi label="Critical" title="Rule level 12-15">
          <div className="soc-kpi-value" style={{ color: k?.by_severity.critical ? SEV_COLOR.critical : undefined }}>{fmt(k?.by_severity.critical)}</div>
        </Kpi>
        <Kpi label="High" title="Rule level 8-11">
          <div className="soc-kpi-value" style={{ color: k?.by_severity.high ? SEV_COLOR.high : undefined }}>{fmt(k?.by_severity.high)}</div>
        </Kpi>
        {k?.open_cases !== null && (
          <Kpi label="Open cases" title="Case management cases not closed or resolved">
            <div className="soc-kpi-value">{fmt(k?.open_cases)}</div>
          </Kpi>
        )}
        <Kpi label="Agents" title="Active / enrolled agents (Wazuh API)">
          <div className="soc-kpi-value">
            {k?.agents ? <>{k.agents.active}<small>/ {k.agents.total}</small></> : '—'}
          </div>
        </Kpi>
        <Kpi label="Sources" title={`Distinct source IPs in ${range}; ${k?.agents_hit ?? 0} agents raised alerts`}>
          <div className="soc-kpi-value">{fmt(k?.sources)}</div>
        </Kpi>
        <Kpi label="Stored" title={`All alerts in ${data?.pattern ?? 'the alerts index'}`}><div className="soc-kpi-value">{fmt(k?.stored)}</div></Kpi>
        <Kpi label="Health" wide>
          <div className="soc-health">
            {(data?.health ?? []).map((h) => (
              <span key={h.id} className="soc-health-chip" title={h.detail} style={{ color: h.status === 'ok' ? 'var(--low)' : h.status === 'warn' ? 'var(--med)' : 'var(--crit)' }}>
                <span className={`soc-dot ${h.status}`} />{h.label}
              </span>
            ))}
          </div>
        </Kpi>
        </div>
        <div className="soc-strip-end">
          <div className="soc-seg" role="group" aria-label="Time range">
            {RANGES.map((r) => <button key={r} className={r === range ? 'on' : ''} onClick={() => pickRange(r)}>{r}</button>)}
          </div>
          <span className={`soc-live ${stale ? 'stale' : ''}`} title={data ? `Updated ${new Date(data.generated_at).toLocaleTimeString()}` : undefined}>
            <span className={`soc-dot ${stale ? 'warn' : 'ok'}`} />{loading && !data ? 'LOADING' : stale ? 'STALE' : 'LIVE'}
          </span>
          <button className="soc-btn" onClick={load} title="Refresh now">↻</button>
          <button className="soc-btn" onClick={fullscreen} title="Full screen (wall display)">⛶</button>
          <Clock />
        </div>
      </div>

      {error && <div className="soc-error">Could not load the overview: {error}</div>}

      <div className="soc-grid">
        {data ? (
          <>
            <AttackMap data={data} onSource={onSource} />
            <Timeline data={data} />
            <TopIps data={data} onSource={onSource} />
            <Mitre data={data} onTechnique={onTechnique} />
          </>
        ) : (
          <section className="soc-panel" style={{ gridArea: 'map', minHeight: 360 }}>
            <div className="soc-empty" style={{ margin: 'auto' }}>{error ? 'No data' : 'Loading overview…'}</div>
          </section>
        )}
        <LiveStream api={api} onDiscover={discover} />
      </div>
    </div>
  );
};
