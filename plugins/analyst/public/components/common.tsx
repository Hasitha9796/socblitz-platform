import React, { useCallback, useEffect, useState } from 'react';
import { EuiBadge, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiLoadingSpinner, EuiPanel, EuiStat, EuiText, EuiToolTip } from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import { Classification, CLASSIFICATION_LABEL, IncidentStatus, Severity, STATUS_LABEL } from '../../common';

export const ErrorCallout = ({ error, title = 'Something went wrong' }: { error?: string | null; title?: string }) =>
  error ? <EuiCallOut title={title} color="danger" iconType="alert"><p>{error}</p></EuiCallOut> : null;

export const Loading = ({ text = 'Loading…' }: { text?: string }) => (
  <EuiFlexGroup alignItems="center" gutterSize="s"><EuiFlexItem grow={false}><EuiLoadingSpinner size="m" /></EuiFlexItem><EuiFlexItem grow={false}><EuiText size="s" color="subdued">{text}</EuiText></EuiFlexItem></EuiFlexGroup>
);

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = [], opts: { intervalMs?: number } = {}) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(async () => {
    setLoading(true);
    try { setData(await fn()); setError(null); } catch (e: any) { setError(e?.message ?? String(e)); } finally { setLoading(false); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    reload();
    if (opts.intervalMs) { const t = setInterval(reload, opts.intervalMs); return () => clearInterval(t); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload]);
  return { data, error, loading, reload, setData };
}

export const StatPanel = ({ title, value, color, onClick, sub }: { title: string; value: React.ReactNode; color?: string; onClick?: () => void; sub?: React.ReactNode }) => (
  <EuiFlexItem style={{ minWidth: 150 }}>
    <EuiPanel paddingSize="m" hasShadow={false} hasBorder onClick={onClick} style={onClick ? { cursor: 'pointer' } : undefined}>
      <EuiStat title={value} description={title} titleColor={color as any} titleSize="m" />
      {sub && <EuiText size="xs" color="subdued">{sub}</EuiText>}
    </EuiPanel>
  </EuiFlexItem>
);

const STATUS_COLOR: Record<IncidentStatus, string> = { queued: 'default', triaging: 'primary', closed: 'success', escalated: 'danger', review: 'warning', skipped: 'hollow' };
export const StatusBadge = ({ status }: { status: IncidentStatus }) => <EuiBadge color={STATUS_COLOR[status]}>{STATUS_LABEL[status]}</EuiBadge>;

const CLS_COLOR: Record<Classification, string> = { true_positive: '#BD271E', suspicious: '#E7664C', benign: '#54B399', false_positive: '#98A2B3' };
export const VerdictBadge = ({ cls, confidence }: { cls?: Classification; confidence?: number }) =>
  cls ? (
    <EuiToolTip content={CLASSIFICATION_LABEL[cls]}>
      <EuiBadge color={CLS_COLOR[cls]}>{cls.replace('_', ' ')}{confidence !== undefined ? ` · ${Math.round(confidence * 100)}%` : ''}</EuiBadge>
    </EuiToolTip>
  ) : <EuiText size="xs" color="subdued">—</EuiText>;

export const SEV_COLOR: Record<Severity, string> = { critical: '#BD271E', high: '#E7664C', medium: '#D6BF57', low: '#6092C0', informational: '#98A2B3' };
export const SeverityBadge = ({ severity }: { severity?: Severity }) => (severity ? <EuiBadge color={SEV_COLOR[severity]}>{severity}</EuiBadge> : null);

export const ago = (iso?: string) => {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
export const fmtTs = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '—');
export const usd = (n?: number) => (n === undefined ? '—' : n < 1 ? `$${n.toFixed(3)}` : `$${n.toFixed(2)}`);
export const fmtMinutes = (m: number) => (m >= 120 ? `${(m / 60).toFixed(1)} h` : `${Math.round(m)} min`);

export const caseUrl = (core: CoreStart, id: string) => core.application.getUrlForApp('wazuhCaseManagement', { path: `#/cases/${encodeURIComponent(id)}` });

/** Incidents per day, stacked by outcome. No chart library. */
const OUTCOMES = [
  { k: 'closed', label: 'Closed by AI', color: '#54B399' },
  { k: 'escalated', label: 'Escalated', color: '#E7664C' },
  { k: 'review', label: 'Needs a human', color: '#D6BF57' },
] as const;
export const DayBars = ({ data }: { data: Array<{ day: string; closed: number; escalated: number; review: number }> }) => {
  const max = Math.max(1, ...data.map((d) => d.closed + d.escalated + d.review));
  const H = 110;
  return (
    <div role="img" aria-label={`Incidents per day: ${data.map((d) => `${d.day} ${d.closed} closed, ${d.escalated} escalated, ${d.review} for review`).join('; ')}`}>
      <EuiFlexGroup gutterSize="m" responsive={false} wrap>
        {OUTCOMES.map((o) => (
          <EuiFlexItem grow={false} key={o.k}><EuiFlexGroup gutterSize="xs" alignItems="center" responsive={false}>
            <EuiFlexItem grow={false}><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: 2, background: o.color }} /></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiText size="xs">{o.label}</EuiText></EuiFlexItem>
          </EuiFlexGroup></EuiFlexItem>
        ))}
      </EuiFlexGroup>
      <div style={{ height: 8 }} />
      <div style={{ display: 'flex', alignItems: 'flex-end', gap: 6, height: H, borderBottom: '1px solid rgba(128,128,128,0.3)' }}>
        {data.map((d) => (
          <EuiToolTip key={d.day} content={`${d.day}: ${d.closed} closed, ${d.escalated} escalated, ${d.review} for review`}>
            <div style={{ display: 'flex', flexDirection: 'column-reverse', height: H, width: 28, gap: 2 }}>
              {OUTCOMES.map((o) => (d as any)[o.k] > 0 && <div key={o.k} style={{ height: Math.max(2, ((d as any)[o.k] / max) * (H - 6)), background: o.color, borderRadius: 2 }} />)}
            </div>
          </EuiToolTip>
        ))}
      </div>
      <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
        {data.map((d) => <div key={d.day} style={{ width: 28, textAlign: 'center' }}><EuiText size="xs" color="subdued">{d.day.slice(5)}</EuiText></div>)}
      </div>
    </div>
  );
};
