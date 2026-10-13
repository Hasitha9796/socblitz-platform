import React, { useMemo, useState } from 'react';
import { Overview, Severity, severityOf } from '../../common';
import { landPath, MAP_H, MAP_W, project } from './world';
import { fmt, Panel, SEV_COLOR, useSize } from './styles';

interface Place {
  key: string;
  lat: number;
  lon: number;
  label: string;
  country: string;
  ips: string[];
  count: number;
  max_level: number;
}

const MAX_POINTS = 80;
const MAX_ARCS = 20;
const MAX_LABELS = 8;

/** Sources at the same coordinates (one city, many IPs) become one point. */
const places = (data: Overview): Place[] => {
  const by = new Map<string, Place>();
  for (const s of data.sources) {
    if (s.internal || s.lat === undefined || s.lon === undefined) continue;
    const key = `${s.lat.toFixed(1)},${s.lon.toFixed(1)}`;
    const p = by.get(key) ?? { key, lat: s.lat, lon: s.lon, label: s.city || s.country || key, country: s.country ?? '', ips: [], count: 0, max_level: 0 };
    p.ips.push(s.ip);
    p.count += s.count;
    p.max_level = Math.max(p.max_level, s.max_level);
    by.set(key, p);
  }
  return [...by.values()].sort((a, b) => b.count - a.count).slice(0, MAX_POINTS);
};

const radius = (count: number) => Math.min(13, 2.5 + 1.6 * Math.log2(1 + count));

/** Arc from the source to HQ, bowed towards the pole so overlapping routes fan out. */
const arcPath = (x1: number, y1: number, x2: number, y2: number) => {
  const mx = (x1 + x2) / 2;
  const my = (y1 + y2) / 2;
  const d = Math.hypot(x2 - x1, y2 - y1);
  return `M${x1.toFixed(1)} ${y1.toFixed(1)}Q${mx.toFixed(1)} ${(my - d * 0.28).toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`;
};

export const AttackMap = ({ data, onSource }: { data: Overview; onSource: (ips: string[]) => void }) => {
  const land = useMemo(() => landPath(), []);
  const pts = useMemo(() => places(data), [data]);
  const [hover, setHover] = useState<Place | null>(null);
  // The map is fitted (centred, uncropped) into whatever the panel gives it;
  // s = map units -> screen px, k = its inverse so labels stay ~10px tall on
  // a phone and on a wall screen alike.
  const [box, cw, ch] = useSize(MAP_W, MAP_H);
  const s = Math.min(cw / MAP_W, ch / MAP_H);
  const k = 1 / s;
  const ox = (cw - MAP_W * s) / 2;
  const oy = (ch - MAP_H * s) / 2;
  // Label the busiest places, skipping any whose text box would overlap one already placed.
  const labels = useMemo(() => {
    const out: Array<{ key: string; label: string; x: number; y: number; w: number }> = [];
    for (const p of pts) {
      if (out.length >= MAX_LABELS) break;
      const [px, py] = project(p.lat, p.lon);
      const l = { key: p.key, label: p.label, x: px + radius(p.count) + 3 * k, y: py + 3.5 * k, w: p.label.length * 6.2 * k };
      if (l.x + l.w > MAP_W) l.x = px - radius(p.count) - 3 * k - l.w; // keep labels on the map near its right edge
      if (!out.some((o) => l.x < o.x + o.w + 6 * k && o.x < l.x + l.w + 6 * k && Math.abs(o.y - l.y) < 13 * k)) out.push(l);
    }
    return out;
  }, [pts, k]);
  const [hx, hy] = project(data.hq.lat, data.hq.lon);
  const external = data.sources.filter((s) => !s.internal);
  const top = external.slice(0, 5);
  const sev = (lvl: number): Severity => severityOf(lvl);

  return (
    <Panel
      area="map"
      title="Attack map"
      extra={<span className="soc-tag">GEOIP</span>}
      sub={`${pts.length} source location${pts.length === 1 ? '' : 's'} · ${data.geo.unknown} unknown · ${data.geo.internal} internal`}
    >
      <div className="soc-map-box"><div className="soc-map">
        <div className="soc-map-canvas" ref={box} style={{ ['--soc-map-ratio' as any]: `${MAP_W} / ${MAP_H}` }}>
        <svg viewBox={`0 0 ${MAP_W} ${MAP_H}`} preserveAspectRatio="xMidYMid meet" role="img" aria-label="Map of alert source locations">
          <defs>
            <radialGradient id="socGlow">
              <stop offset="0%" stopColor="#fff" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#fff" stopOpacity="0" />
            </radialGradient>
          </defs>
          <path d={land} stroke="#1f4466" strokeWidth={2.3} strokeLinecap="round" opacity={0.85} />

          {pts.slice(0, MAX_ARCS).map((p) => {
            const [x, y] = project(p.lat, p.lon);
            return <path key={`a-${p.key}`} className="soc-arc" d={arcPath(x, y, hx, hy)} stroke={SEV_COLOR[sev(p.max_level)]} />;
          })}

          {/* HQ */}
          <g>
            <circle cx={hx} cy={hy} r={6} fill="none" stroke="var(--hq)" strokeWidth={1.5}>
              <animate attributeName="r" values="6;16;6" dur="3s" repeatCount="indefinite" />
              <animate attributeName="opacity" values="1;0;1" dur="3s" repeatCount="indefinite" />
            </circle>
            <circle cx={hx} cy={hy} r={5} fill="none" stroke="var(--hq)" strokeWidth={1.5} />
            <circle cx={hx} cy={hy} r={2.5} fill="var(--hq)" />
            <text
              x={hx + 9 + data.hq.label.length * 6.6 * k > MAP_W ? hx - 9 : hx + 9}
              textAnchor={hx + 9 + data.hq.label.length * 6.6 * k > MAP_W ? 'end' : 'start'}
              y={hy + 12 * Math.min(k, 1.6)} className="soc-map-label" style={{ fill: 'var(--hq)', fontWeight: 600, fontSize: 11 * k, strokeWidth: 3 * k }}>{data.hq.label}</text>
          </g>

          {[...pts].reverse().map((p) => {
            const [x, y] = project(p.lat, p.lon);
            const r = radius(p.count);
            const c = SEV_COLOR[sev(p.max_level)];
            return (
              <g
                key={p.key}
                className="soc-point"
                onMouseEnter={() => setHover(p)}
                onMouseLeave={() => setHover(null)}
                onClick={() => onSource(p.ips)}
              >
                <circle cx={x} cy={y} r={r * 2.4} fill={c} opacity={0.14} />
                {sev(p.max_level) === 'critical' && (
                  <circle cx={x} cy={y} r={r} fill="none" stroke={c} strokeWidth={1.2}>
                    <animate attributeName="r" values={`${r};${r * 3};${r}`} dur="2.2s" repeatCount="indefinite" />
                    <animate attributeName="opacity" values="0.9;0;0.9" dur="2.2s" repeatCount="indefinite" />
                  </circle>
                )}
                <circle className="soc-point-core" cx={x} cy={y} r={r} fill={c} stroke="rgba(0,0,0,.4)" strokeWidth={1} />
              </g>
            );
          })}

          {labels.map((l) => (
            <text key={`l-${l.key}`} x={l.x} y={l.y} className="soc-map-label" style={{ fontSize: 10 * k, strokeWidth: 3 * k }}>{l.label}</text>
          ))}
        </svg>

        {hover && (() => {
          const [x, y] = project(hover.lat, hover.lon);
          return (
            <div className="soc-map-hover" style={{ left: ox + x * s, top: oy + y * s }}>
              <div style={{ color: '#fff' }}>{[hover.label, hover.country].filter((v, i, a) => v && a.indexOf(v) === i).join(', ')}</div>
              <div style={{ color: SEV_COLOR[sev(hover.max_level)] }}>{fmt(hover.count)} alerts · max level {hover.max_level}</div>
              <div style={{ color: 'var(--muted)' }}>{hover.ips.slice(0, 4).join(', ')}{hover.ips.length > 4 ? ` +${hover.ips.length - 4}` : ''}</div>
            </div>
          );
        })()}
        </div>

        <div className="soc-map-overlay">
          <h4>Top sources</h4>
          <div>
            {top.length === 0 && <div style={{ color: 'var(--dim)' }}>none</div>}
            {top.map((s) => (
              <div key={s.ip} className="soc-src-row" onClick={() => onSource([s.ip])} title={`${fmt(s.count)} alerts, max level ${s.max_level}`}>
                <span className="soc-dot" style={{ background: SEV_COLOR[sev(s.max_level)] }} />
                <span style={{ color: '#fff' }}>{s.ip}</span>
                <span style={{ color: 'var(--muted)' }}>{s.city || s.country || 'no geo entry'}</span>
              </div>
            ))}
          </div>
          <h4>Unknown · no geo entry · {data.geo.unknown}</h4>
          <h4 style={{ margin: 0 }}>Internal sources · {data.geo.internal}</h4>
        </div>

        <div className="soc-legend soc-map-legend">
          {(['critical', 'high', 'medium', 'low'] as Severity[]).map((s) => (
            <span key={s}><span className="soc-dot" style={{ background: SEV_COLOR[s] }} />{s.toUpperCase()}</span>
          ))}
          <span><span className="soc-dot" style={{ background: 'var(--hq)' }} />HQ</span>
        </div>
      </div></div>
    </Panel>
  );
};
