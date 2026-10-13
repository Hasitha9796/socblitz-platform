import React, { useCallback, useEffect, useState } from 'react';
import { EuiBadge, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiLoadingSpinner, EuiPanel, EuiStat, EuiText, EuiToolTip, EuiHealth } from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import type { ContainmentMode, RunStatus, StepStatus } from '../../common';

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

export const ModeBadge = ({ mode }: { mode: ContainmentMode }) =>
  mode === 'live'
    ? <EuiToolTip content="Containment steps execute for real"><EuiBadge color="danger" iconType="bolt">LIVE</EuiBadge></EuiToolTip>
    : <EuiToolTip content="Containment steps are logged as 'would have…', nothing is executed on endpoints"><EuiBadge color="hollow" iconType="eyeClosed">SIMULATE</EuiBadge></EuiToolTip>;

const RUN_COLOR: Record<RunStatus, string> = {
  running: 'primary', waiting: 'default', awaiting_approval: 'warning', success: 'success', failed: 'danger', stopped: 'default', cancelled: 'hollow',
};
const RUN_LABEL: Record<RunStatus, string> = {
  running: 'running', waiting: 'waiting', awaiting_approval: 'needs approval', success: 'done', failed: 'failed', stopped: 'stopped', cancelled: 'cancelled',
};
export const RunStatusBadge = ({ status }: { status: RunStatus }) => <EuiBadge color={RUN_COLOR[status]}>{RUN_LABEL[status]}</EuiBadge>;

export const STEP_STATUS_COLOR: Record<StepStatus, string> = {
  success: '#54B399', simulated: '#6092C0', skipped: '#98A2B3', failed: '#E7664C', waiting: '#D6BF57', awaiting_approval: '#D6BF57', approved: '#54B399', rejected: '#E7664C',
};
export const StepStatusHealth = ({ status }: { status: StepStatus }) => (
  <EuiHealth color={STEP_STATUS_COLOR[status]}>{status === 'awaiting_approval' ? 'awaiting approval' : status}</EuiHealth>
);

export const ago = (iso?: string) => {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};
export const until = (iso?: string) => {
  if (!iso) return '—';
  const s = Math.round((Date.parse(iso) - Date.now()) / 1000);
  if (s <= 0) return 'now';
  if (s < 60) return `in ${s}s`;
  if (s < 3600) return `in ${Math.round(s / 60)} min`;
  return `in ${Math.round(s / 3600)} h`;
};
export const fmtTs = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '—');
export const duration = (a?: string, b?: string) => {
  if (!a) return '—';
  const s = Math.max(0, ((b ? Date.parse(b) : Date.now()) - Date.parse(a)) / 1000);
  return s < 60 ? `${s.toFixed(s < 10 ? 1 : 0)}s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
};

export const caseUrl = (core: CoreStart, id: string) => core.application.getUrlForApp('wazuhCaseManagement', { path: `#/cases/${encodeURIComponent(id)}` });

/** Runs per day, stacked: runs with containment (orange) on runs without (blue). No chart library. */
const RUN_BLUE = '#2F7FD8';
const CONTAIN_ORANGE = '#E7664C';
export const DayBars = ({ data, label }: { data: Array<{ day: string; runs: number; contained: number }>; label: string }) => {
  const max = Math.max(1, ...data.map((d) => d.runs));
  const H = 110;
  const swatch = (c: string, t: string) => (
    <EuiFlexItem grow={false}><EuiFlexGroup gutterSize="xs" alignItems="center" responsive={false}>
      <EuiFlexItem grow={false}><span style={{ display: 'inline-block', width: 10, height: 10, borderRadius: 2, background: c }} /></EuiFlexItem>
      <EuiFlexItem grow={false}><EuiText size="xs">{t}</EuiText></EuiFlexItem>
    </EuiFlexGroup></EuiFlexItem>
  );
  return (
    <div role="img" aria-label={`${label}: ${data.map((d) => `${d.day} ${d.runs} runs, ${d.contained} contained`).join('; ')}`}>
      <EuiFlexGroup gutterSize="m" responsive={false}>{swatch(RUN_BLUE, 'Runs')}{swatch(CONTAIN_ORANGE, 'With containment')}</EuiFlexGroup>
      <div style={{ height: 8 }} />
      <div style={{ display: 'flex', alignItems: 'flex-end', gap: 6, height: H, borderBottom: '1px solid rgba(128,128,128,0.3)' }}>
        {data.map((d) => {
          const other = d.runs - d.contained;
          return (
            <EuiToolTip key={d.day} content={`${d.day}: ${d.runs} runs, ${d.contained} with containment`}>
              <div style={{ display: 'flex', flexDirection: 'column', justifyContent: 'flex-end', height: H, width: 28, cursor: 'default' }}>
                {other > 0 && <div style={{ height: Math.max(2, (other / max) * H), background: RUN_BLUE, borderRadius: '4px 4px 0 0', marginBottom: d.contained ? 2 : 0 }} />}
                {d.contained > 0 && <div style={{ height: Math.max(2, (d.contained / max) * H), background: CONTAIN_ORANGE, borderRadius: other > 0 ? 0 : '4px 4px 0 0' }} />}
              </div>
            </EuiToolTip>
          );
        })}
      </div>
      <div style={{ display: 'flex', gap: 6, marginTop: 4 }}>
        {data.map((d) => <div key={d.day} style={{ width: 28, textAlign: 'center' }}><EuiText size="xs" color="subdued">{d.day.slice(5)}</EuiText></div>)}
      </div>
    </div>
  );
};
