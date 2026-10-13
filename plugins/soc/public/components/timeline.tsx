import React, { useState } from 'react';
import { Overview, Severity, TimeBucket } from '../../common';
import { fmt, Panel, SEV_COLOR, useSize } from './styles';

const STACK: Severity[] = ['low', 'medium', 'high', 'critical']; // bottom -> top


const niceMax = (v: number) => {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  const m = v / p;
  return (m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
};

const tick = (t: number, range: string) => {
  const d = new Date(t);
  const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
  return range === '7d' ? `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${hm}` : hm;
};

export const Timeline = ({ data }: { data: Overview }) => {
  const [ref, width, height] = useSize(600, 200);
  // Low-level noise outnumbers everything else by orders of magnitude, so it
  // starts hidden; the volume line still carries the total.
  const [shown, setShown] = useState<Record<Severity, boolean>>({ low: false, medium: true, high: true, critical: true });
  const [hover, setHover] = useState<number | null>(null);
  const b: TimeBucket[] = data.timeline.buckets;

  const H = Math.max(160, height);
  const pad = { l: 36, r: 40, t: 10, b: 22 };
  const iw = width - pad.l - pad.r;
  const ih = H - pad.t - pad.b;
  const stackOf = (x: TimeBucket) => STACK.reduce((s, k) => s + (shown[k] ? x[k] : 0), 0);
  const yMax = niceMax(Math.max(0, ...b.map(stackOf)));
  const vMax = niceMax(Math.max(0, ...b.map((x) => x.total)));
  const bw = b.length ? iw / b.length : iw;
  const y = (v: number) => pad.t + ih - (v / yMax) * ih;
  const yv = (v: number) => pad.t + ih - (v / vMax) * ih;
  const line = b.map((x, i) => `${i ? 'L' : 'M'}${(pad.l + bw * (i + 0.5)).toFixed(1)} ${yv(x.total).toFixed(1)}`).join('');
  const ticks = b.length ? [0, Math.floor(b.length / 2), b.length - 1] : [];
  const h = hover !== null ? b[hover] : undefined;

  return (
    <Panel area="time" title="Alerts over time" sub={`per ${data.timeline.interval} · ${data.range}`}>
      <div ref={ref} className="soc-chart" onMouseLeave={() => setHover(null)}>
        <svg width={width} height={H}>
          {[0, 0.5, 1].map((f) => (
            <g key={f}>
              <line x1={pad.l} x2={width - pad.r} y1={y(yMax * f)} y2={y(yMax * f)} stroke="#1a2a3e" strokeDasharray={f ? '2 3' : undefined} />
              <text x={pad.l - 6} y={y(yMax * f) + 3} textAnchor="end" fontSize={10} fill="#7d91a9">{fmt(yMax * f)}</text>
              <text x={width - pad.r + 6} y={yv(vMax * f) + 3} fontSize={10} fill="#3a6f8f">{fmt(vMax * f)}</text>
            </g>
          ))}
          {b.map((x, i) => {
            let acc = 0;
            const bx = pad.l + bw * i + Math.max(0.5, bw * 0.14);
            const w = Math.max(1, bw * 0.72);
            return (
              <g key={x.t} onMouseEnter={() => setHover(i)}>
                <rect x={pad.l + bw * i} y={pad.t} width={bw} height={ih} fill={hover === i ? 'rgba(34,195,238,.07)' : 'transparent'} />
                {STACK.filter((k) => shown[k] && x[k] > 0).map((k) => {
                  const y0 = y(acc);
                  acc += x[k];
                  const y1 = y(acc);
                  return <rect key={k} x={bx} y={y1} width={w} height={Math.max(1, y0 - y1)} fill={SEV_COLOR[k]} opacity={0.92} />;
                })}
              </g>
            );
          })}
          <path d={line} fill="none" stroke="#2a8fbf" strokeWidth={1.5} opacity={0.9} pointerEvents="none" />
          {ticks.map((i) => (
            <text key={i} x={pad.l + bw * (i + 0.5)} y={H - 6} fontSize={10} fill="#7d91a9" textAnchor={i === 0 ? 'start' : i === b.length - 1 ? 'end' : 'middle'}>
              {tick(b[i].t, data.range)}
            </text>
          ))}
        </svg>
        {h && hover !== null && (
          <div
            className="soc-map-hover"
            style={{ left: Math.min(Math.max(pad.l + bw * (hover + 0.5), 90), width - 90), top: pad.t + 4, transform: 'translate(-50%, 0)' }}
          >
            <div style={{ color: '#fff' }}>{new Date(h.t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })}</div>
            {(['critical', 'high', 'medium', 'low'] as Severity[]).map((k) => (
              <div key={k} style={{ color: SEV_COLOR[k] }}>{k.padEnd(8, ' ')} {fmt(h[k])}</div>
            ))}
            <div style={{ color: '#2a8fbf' }}>{'total'.padEnd(8, ' ')} {fmt(h.total)}</div>
          </div>
        )}
      </div>
      <div className="soc-legend" style={{ marginTop: 6 }}>
        {(['critical', 'high', 'medium', 'low'] as Severity[]).map((k) => (
          <button key={k} className={shown[k] ? '' : 'off'} onClick={() => setShown({ ...shown, [k]: !shown[k] })} title="Show / hide">
            <span className="soc-sq" style={{ background: SEV_COLOR[k] }} />{k}
          </button>
        ))}
        <span><span className="soc-sq" style={{ background: '#2a8fbf' }} />alert volume (right axis)</span>
      </div>
    </Panel>
  );
};
