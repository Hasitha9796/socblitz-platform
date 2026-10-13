import React, { useEffect, useRef, useState } from 'react';
import { Severity, severityOf } from '../../common';

/** Severity colours shared by every panel (badges, map points, bars, MITRE cells). */
export const SEV_COLOR: Record<Severity, string> = {
  critical: '#f0384f',
  high: '#f7862a',
  medium: '#f2c230',
  low: '#2fd29a',
};

/** Rendered size of an element, tracked live (window resize, nav dock, full screen). */
export const useSize = (initialW = 600, initialH = 200) => {
  const ref = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: initialW, h: initialH });
  useEffect(() => {
    if (!ref.current) return;
    const ro = new ResizeObserver((e) => {
      const r = e[0].contentRect;
      setSize({ w: Math.max(240, Math.floor(r.width)), h: Math.max(120, Math.floor(r.height)) });
    });
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  return [ref, size.w, size.h] as const;
};

export const fmt = (n: number | null | undefined): string => {
  if (n === null || n === undefined || !isFinite(n)) return '—';
  if (n >= 1e6) return `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)}M`;
  if (n >= 1e4) return `${(n / 1e3).toFixed(n >= 1e5 ? 0 : 1)}k`;
  return n.toLocaleString();
};

/**
 * The console is deliberately always dark, whatever the dashboard theme:
 * it is built to sit on a SOC wall screen and to read at a glance, and the
 * severity palette is tuned against this background.
 */
export const SocStyles = () => (
  <style>{`
    .socblitzSoc {
      --bg: #060c15; --panel: #0b1420; --panel-2: #0e1928; --line: #1a2a3e; --line-2: #24384f;
      --text: #d7e3f1; --muted: #7d91a9; --dim: #4f6379; --accent: #22c3ee; --hq: #3aa0ff;
      --crit: ${SEV_COLOR.critical}; --high: ${SEV_COLOR.high}; --med: ${SEV_COLOR.medium}; --low: ${SEV_COLOR.low};
      --mono: ui-monospace, 'JetBrains Mono', 'SFMono-Regular', Menlo, Consolas, monospace;
      background: var(--bg); color: var(--text); min-height: 100%; padding: 12px;
      /* breakpoints follow the space the page really has (docked nav, split screen), not the window */
      container: soc / inline-size;
      display: flex; flex-direction: column;
      font-family: var(--mono); font-size: 12px; box-sizing: border-box;
    }
    .socblitzSoc *, .socblitzSoc *::before, .socblitzSoc *::after { box-sizing: border-box; }
    .socblitzSoc:fullscreen { overflow: auto; padding: 16px; min-height: 100vh; }
    .socblitzSoc button { font-family: var(--mono); }

    /* ---- KPI strip ---- */
    .soc-strip { display: flex; flex-wrap: wrap; align-items: stretch; background: var(--panel); border: 1px solid var(--line);
      border-radius: 4px; margin-bottom: 12px; }
    .soc-kpis { flex: 1 1 560px; min-width: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(112px, 1fr));
      overflow: hidden; border-left: 1px solid var(--line); border-right: 1px solid var(--line); }
    /* dividers drawn by each cell (right + bottom, clipped at the edges) so an unfilled last row stays plain panel */
    .soc-kpi { padding: 10px 16px; min-width: 0; box-shadow: 1px 0 0 var(--line), 0 1px 0 var(--line); }
    .soc-kpi.wide { grid-column: span 2; }
    .soc-brand { display: flex; align-items: center; gap: 10px; padding: 10px 18px; flex: 0 0 auto; }
    .soc-brand-ring { width: 30px; height: 30px; border-radius: 50%; border: 2px solid var(--accent); position: relative; flex: none;
      box-shadow: 0 0 12px rgba(34,195,238,.35); }
    .soc-brand-ring::after { content: ''; position: absolute; inset: 7px; border-radius: 50%; background: var(--accent); opacity: .85; }
    .soc-brand b { display: block; letter-spacing: .22em; font-size: 14px; color: #fff; }
    .soc-brand span { display: block; letter-spacing: .18em; font-size: 10px; color: var(--accent); }
    .soc-kpi-label { font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: var(--muted); white-space: nowrap; }
    .soc-kpi-value { font-size: 26px; line-height: 1.15; font-weight: 600; color: #fff; white-space: nowrap; font-variant-numeric: tabular-nums; }
    .soc-kpi-value small { font-size: 12px; color: var(--muted); font-weight: 400; margin-left: 4px; }
    .soc-kpi-rate { display: flex; align-items: flex-end; gap: 10px; }
    .soc-kpi-rate .soc-kpi-value { color: var(--accent); }
    .soc-health { display: flex; flex-wrap: wrap; gap: 4px 12px; margin-top: 6px; }
    .soc-health-chip { display: inline-flex; align-items: center; gap: 5px; font-size: 11px; letter-spacing: .08em; text-transform: uppercase; cursor: default; }
    .soc-dot { width: 7px; height: 7px; border-radius: 50%; flex: none; display: inline-block; }
    .soc-dot.ok { background: var(--low); box-shadow: 0 0 6px var(--low); }
    .soc-dot.warn { background: var(--med); box-shadow: 0 0 6px var(--med); }
    .soc-dot.down { background: var(--crit); box-shadow: 0 0 6px var(--crit); }
    .soc-strip-end { margin-left: auto; display: flex; align-items: center; justify-content: flex-end; gap: 12px; padding: 8px 16px; flex-wrap: wrap; }
    .soc-live { display: inline-flex; align-items: center; gap: 6px; border: 1px solid rgba(47,210,154,.45); color: var(--low);
      padding: 3px 8px; border-radius: 3px; letter-spacing: .14em; font-size: 10px; background: rgba(47,210,154,.07); }
    .soc-live.stale { border-color: rgba(242,194,48,.5); color: var(--med); background: rgba(242,194,48,.07); }
    .soc-live .soc-dot { animation: soc-blink 1.6s ease-in-out infinite; }
    .soc-clock { text-align: right; }
    .soc-clock b { display: block; font-size: 20px; color: #fff; font-variant-numeric: tabular-nums; letter-spacing: .04em; }
    .soc-clock span { font-size: 10px; color: var(--muted); letter-spacing: .12em; }
    .soc-seg { display: inline-flex; border: 1px solid var(--line-2); border-radius: 3px; overflow: hidden; }
    .soc-seg button, .soc-btn { background: transparent; border: 0; color: var(--muted); padding: 4px 9px; font-size: 11px; cursor: pointer; letter-spacing: .06em; }
    .soc-seg button + button { border-left: 1px solid var(--line-2); }
    .soc-seg button.on { background: rgba(34,195,238,.14); color: var(--accent); }
    .soc-btn { border: 1px solid var(--line-2); border-radius: 3px; }
    .soc-btn:hover, .soc-seg button:hover { color: #fff; }
    .soc-btn.accent { color: var(--accent); border-color: rgba(34,195,238,.5); }

    /* ---- grid ---- */
    .soc-grid { display: grid; gap: 12px; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(380px, .95fr);
      grid-template-areas: "map map stream" "time ips stream" "mitre mitre mitre";
      flex: 1 1 auto; grid-template-rows: minmax(min-content, 3fr) minmax(min-content, 2fr) auto; }
    @container soc (max-width: 1180px) {
      .soc-grid { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); grid-template-areas: "map map" "time ips" "stream stream" "mitre mitre";
        grid-template-rows: minmax(min-content, 3fr) minmax(min-content, 2fr) auto auto; }
      .soc-stream .soc-panel-body { min-height: 520px; }
    }
    @container soc (max-width: 820px) {
      .soc-grid { grid-template-columns: minmax(0, 1fr); grid-template-areas: "map" "time" "ips" "stream" "mitre"; grid-template-rows: none; }
      .soc-kpis { flex-basis: 100%; border-left: 0; border-right: 0; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }
      .soc-strip-end { margin-left: 0; width: 100%; justify-content: space-between; }
      .soc-kpi-value { font-size: 22px; }
    }
    .soc-panel { background: var(--panel); border: 1px solid var(--line); border-radius: 4px; position: relative; min-width: 0;
      display: flex; flex-direction: column; }
    .soc-panel::before { content: ''; position: absolute; top: -1px; left: 12px; width: 28px; height: 2px; background: var(--accent); }
    .soc-panel-head { display: flex; align-items: center; gap: 10px; padding: 11px 14px; border-bottom: 1px solid var(--line); flex-wrap: wrap; }
    .soc-panel-head h3 { margin: 0; font-size: 12px; letter-spacing: .24em; text-transform: uppercase; color: #fff; font-weight: 600; }
    .soc-panel-head .soc-sub { margin-left: auto; color: var(--muted); font-size: 11px; }
    .soc-panel-body { padding: 12px 14px; flex: 1 1 auto; min-height: 0; position: relative; display: flex; flex-direction: column; }
    .soc-tag { border: 1px solid rgba(58,160,255,.5); color: var(--hq); font-size: 10px; letter-spacing: .14em; padding: 2px 6px; border-radius: 2px; }
    .soc-empty { color: var(--dim); padding: 24px 0; text-align: center; }
    .soc-error { border: 1px solid rgba(240,56,79,.5); background: rgba(240,56,79,.08); color: #ffb3bd; padding: 8px 12px; border-radius: 3px; margin-bottom: 12px; }
    .soc-legend { display: flex; flex-wrap: wrap; gap: 4px 14px; font-size: 11px; color: var(--muted); }
    .soc-legend > * { display: inline-flex; align-items: center; gap: 5px; }
    .soc-legend button { background: none; border: 0; padding: 0; color: inherit; cursor: pointer; font-size: 11px; display: inline-flex; align-items: center; gap: 5px; }
    .soc-legend button.off { opacity: .35; }
    .soc-sq { width: 9px; height: 9px; border-radius: 2px; display: inline-block; }

    /* ---- map ---- */
    .soc-map-box { container: socmap / inline-size; }
    .soc-map { position: relative; }
    .soc-map-box, .soc-map { flex: 1 1 auto; display: flex; flex-direction: column; min-height: 0; }
    /* never shorter than the map's own aspect ratio, taller when the row has room (map stays centred) */
    .soc-map-canvas { position: relative; flex: 1 1 auto; aspect-ratio: var(--soc-map-ratio); }
    .soc-map-canvas svg { position: absolute; inset: 0; width: 100%; height: 100%; display: block; }
    .soc-chart { position: relative; flex: 1 1 auto; min-height: 200px; }
    .soc-chart svg { position: absolute; left: 0; top: 0; display: block; }
    .soc-ips { flex: 1 1 auto; display: flex; flex-direction: column; justify-content: space-around; }
    .soc-arc { fill: none; stroke-width: 1.1; stroke-dasharray: 5 4; animation: soc-dash 1.4s linear infinite; opacity: .75; }
    .soc-point { cursor: pointer; }
    .soc-point:hover .soc-point-core { stroke: #fff; stroke-width: 1.5; }
    .soc-map-label { font-size: 9px; fill: #b8c7da; font-family: var(--mono); paint-order: stroke; stroke: var(--bg); stroke-width: 3px; pointer-events: none; }
    .soc-map-overlay { position: absolute; left: 8px; bottom: 8px; background: rgba(6,12,21,.88); border: 1px solid var(--line-2);
      border-radius: 3px; padding: 8px 10px; min-width: 230px; max-width: 46%; }
    .soc-map-overlay h4 { margin: 0 0 4px; font-size: 10px; letter-spacing: .18em; color: var(--muted); font-weight: 600; text-transform: uppercase; }
    .soc-map-overlay h4 + div { margin-bottom: 6px; }
    .soc-src-row { display: grid; grid-template-columns: 10px minmax(0, 1fr) minmax(0, 1fr); gap: 6px; align-items: center; line-height: 1.7;
      cursor: pointer; white-space: nowrap; }
    .soc-src-row > span { overflow: hidden; text-overflow: ellipsis; }
    .soc-src-row:hover { color: #fff; }
    .soc-map-hover { position: absolute; pointer-events: none; background: rgba(6,12,21,.95); border: 1px solid var(--line-2);
      padding: 6px 9px; border-radius: 3px; transform: translate(-50%, calc(-100% - 12px)); white-space: nowrap; z-index: 2; }
    .soc-map-legend { position: absolute; right: 10px; bottom: 8px; }
    @container socmap (max-width: 1000px) {
      .soc-map-overlay { position: static; max-width: none; min-width: 0; margin-top: 10px; }
      .soc-map-overlay h4 + div { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 260px), 1fr)); column-gap: 18px; }
      .soc-map-legend { position: static; margin-top: 8px; }
    }

    /* ---- top IPs ---- */
    .soc-ip { display: grid; grid-template-columns: minmax(0, 1.1fr) minmax(60px, 1fr) 46px; gap: 12px; align-items: center; padding: 5px 0; cursor: pointer; }
    .soc-ip:hover .soc-ip-addr { color: var(--accent); }
    .soc-ip-addr { font-size: 13px; color: #fff; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .soc-ip-geo { font-size: 10px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .soc-bar { height: 8px; background: #132235; border-radius: 1px; overflow: hidden; }
    .soc-bar > div { height: 100%; }
    .soc-ip-n { text-align: right; font-size: 13px; color: #fff; font-variant-numeric: tabular-nums; }

    /* ---- stream ---- */
    /* absolutely positioned so the stream never sets the grid row height: it fills whatever the map + charts rows give it */
    .soc-stream .soc-panel-body { padding: 0; min-height: 320px; }
    .soc-stream-body { position: absolute; inset: 0; overflow: auto; }
    .soc-stream table { width: 100%; border-collapse: collapse; table-layout: fixed; }
    .soc-stream th { position: sticky; top: 0; background: var(--panel-2); text-align: left; font-weight: 500; color: var(--muted);
      font-size: 10px; letter-spacing: .16em; padding: 7px 8px; z-index: 1; }
    .soc-stream td { padding: 5px 8px; border-top: 1px solid rgba(26,42,62,.6); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .soc-stream tr.soc-row { cursor: pointer; }
    .soc-stream tr.soc-row:hover td { background: rgba(34,195,238,.06); }
    .soc-stream tr.fresh td { animation: soc-fresh 3s ease-out; }
    .soc-stream .t { color: var(--muted); font-variant-numeric: tabular-nums; }
    .soc-stream .arrow { color: var(--dim); padding: 0 4px; }
    .soc-stream .tgt { color: var(--accent); }
    .soc-sev { display: inline-block; min-width: 44px; text-align: center; font-size: 9px; letter-spacing: .12em; padding: 2px 4px;
      border: 1px solid currentColor; border-radius: 2px; text-transform: uppercase; }
    .soc-select { background: transparent; color: var(--muted); border: 1px solid var(--line-2); border-radius: 3px; font-family: var(--mono); font-size: 11px; padding: 3px 4px; }
    .soc-select option { background: var(--panel); }

    /* ---- MITRE ---- */
    .soc-mitre { overflow-x: auto; }
    .soc-mitre-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(118px, 1fr)); gap: 14px 6px; }
    .soc-tac h5 { margin: 0; font-size: 10px; letter-spacing: .1em; text-transform: uppercase; color: #fff; font-weight: 600; white-space: nowrap; }
    .soc-tac .meta { font-size: 10px; color: var(--muted); margin: 2px 0 6px; white-space: nowrap; }
    .soc-tac.hit .meta { color: var(--high); }
    .soc-tech { display: flex; justify-content: space-between; gap: 6px; padding: 4px 6px; margin-bottom: 4px; border-radius: 2px; font-size: 11px;
      cursor: pointer; border: 1px solid; white-space: nowrap; }
    .soc-tech span:first-child { overflow: hidden; text-overflow: ellipsis; }
    .soc-tech:hover { filter: brightness(1.3); }
    .soc-tech-empty { height: 24px; margin-bottom: 4px; border-radius: 2px; background: rgba(26,42,62,.35); }
    /* placeholders only line rows up while all 14 tactics sit side by side */
    @container soc (max-width: 1780px) { .soc-tech-empty { display: none; } }
    .soc-more { background: none; border: 0; color: var(--muted); font-size: 10px; cursor: pointer; padding: 2px 0; }
    .soc-more:hover { color: var(--accent); }

    @keyframes soc-dash { to { stroke-dashoffset: -18; } }
    @keyframes soc-blink { 50% { opacity: .35; } }
    @keyframes soc-fresh { from { background: rgba(34,195,238,.22); } to { background: transparent; } }
    @media (prefers-reduced-motion: reduce) {
      .soc-arc, .soc-live .soc-dot, .soc-stream tr.fresh td { animation: none; }
      .socblitzSoc animate { display: none; }
    }
  `}</style>
);

export const Panel = ({ title, sub, extra, className, area, children }: {
  title: string; sub?: React.ReactNode; extra?: React.ReactNode; className?: string; area: string; children: React.ReactNode;
}) => (
  <section className={`soc-panel ${className ?? ''}`} style={{ gridArea: area }}>
    <div className="soc-panel-head">
      <h3>{title}</h3>
      {extra}
      {sub !== undefined && <span className="soc-sub">{sub}</span>}
    </div>
    <div className="soc-panel-body">{children}</div>
  </section>
);

export const SevBadge = ({ level }: { level: number }) => {
  const sev = severityOf(level);
  return (
    <span className="soc-sev" style={{ color: SEV_COLOR[sev], background: `${SEV_COLOR[sev]}14` }} title={`Rule level ${level}`}>
      {sev === 'critical' ? 'crit' : sev === 'medium' ? 'med' : sev}
    </span>
  );
};
