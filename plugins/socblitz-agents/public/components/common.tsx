import React, { useCallback, useEffect, useState } from 'react';
import { EuiBadge, EuiCallOut, EuiHealth, EuiLoadingSpinner, EuiText, EuiFlexGroup, EuiFlexItem, EuiPanel, EuiStat } from '@elastic/eui';

export const ErrorCallout = ({ error, title = 'Something went wrong' }: { error?: string | null; title?: string }) =>
  error ? (
    <EuiCallOut title={title} color="danger" iconType="alert">
      <p>{error}</p>
    </EuiCallOut>
  ) : null;

export const Loading = ({ text = 'Loading…' }: { text?: string }) => (
  <EuiFlexGroup alignItems="center" gutterSize="s">
    <EuiFlexItem grow={false}><EuiLoadingSpinner size="m" /></EuiFlexItem>
    <EuiFlexItem grow={false}><EuiText size="s" color="subdued">{text}</EuiText></EuiFlexItem>
  </EuiFlexGroup>
);

export const AgentStatus = ({ status }: { status: string }) => {
  const s = (status || '').toLowerCase();
  const color = s === 'active' ? 'success' : s === 'pending' ? 'warning' : s === 'never_connected' ? 'subdued' : 'danger';
  const label = s === 'never_connected' ? 'never connected' : s || 'unknown';
  return <EuiHealth color={color}>{label}</EuiHealth>;
};

export const OsBadge = ({ agent }: { agent: { os?: { name?: string; platform?: string }; } }) => {
  const p = (agent.os?.platform || agent.os?.name || '').toLowerCase();
  const label = p.includes('win') ? 'Windows' : p.includes('darwin') || p.includes('mac') ? 'macOS'
    : p.includes('sunos') || p.includes('solaris') ? 'Solaris' : p.includes('aix') ? 'AIX'
    : p.includes('hp-ux') || p.includes('hpux') ? 'HP-UX' : p ? 'Linux' : '—';
  return <EuiBadge color="hollow">{label}</EuiBadge>;
};

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = [], opts: { intervalMs?: number } = {}) {
  const [data, setData] = useState<T | undefined>();
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(async () => {
    setLoading(true);
    try { setData(await fn()); setError(null); }
    catch (e: any) { setError(e?.message ?? String(e)); }
    finally { setLoading(false); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    reload();
    if (opts.intervalMs) { const t = setInterval(reload, opts.intervalMs); return () => clearInterval(t); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload]);
  return { data, error, loading, reload, setData };
}

export const StatPanel = ({ title, value, color, onClick }: { title: string; value: React.ReactNode; color?: string; onClick?: () => void }) => (
  <EuiFlexItem>
    <EuiPanel paddingSize="m" hasShadow={false} hasBorder onClick={onClick} style={onClick ? { cursor: 'pointer' } : undefined}>
      <EuiStat title={value} description={title} titleColor={color as any} titleSize="m" />
    </EuiPanel>
  </EuiFlexItem>
);

export const humanSize = (n: number) => {
  if (!n) return '—';
  const u = ['B', 'KB', 'MB', 'GB'];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
};

export const humanDuration = (seconds: number) => {
  if (!seconds || seconds < 0) return '—';
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
};

export const ago = (epochMs: number) => {
  if (!epochMs) return '—';
  const s = Math.max(0, Math.round((Date.now() - epochMs) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};

export const fmtTime = (iso?: string | number) => {
  if (!iso) return '—';
  const d = typeof iso === 'number' ? new Date(iso) : new Date(iso);
  return isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
};

/** Colour for a usage percentage against a threshold (or the usual 75/90). */
export const pctColor = (pct: number, threshold?: number): 'success' | 'warning' | 'danger' => {
  const t = threshold ?? 90;
  if (pct >= t) return 'danger';
  if (pct >= Math.min(t - 10, 75)) return 'warning';
  return 'success';
};

export const PctBadge = ({ pct, threshold }: { pct?: number; threshold?: number }) =>
  pct === undefined || pct === null || isNaN(pct) ? <EuiText size="xs" color="subdued">—</EuiText>
    : <EuiBadge color={pctColor(pct, threshold)}>{Math.round(pct)}%</EuiBadge>;

/** Shown in place of a page when Digital Forensics-backed features are unavailable. */
export const Unavailable = ({ reason, title = 'Endpoint management is unavailable' }: { reason?: string; title?: string }) => (
  <EuiCallOut title={title} color="warning" iconType="help">
    <p>{reason || 'The socblitzForensics plugin and a configured Digital Forensics server are required for this feature.'}</p>
    <p>
      Remote shell, files, processes, services, scripts and monitoring all run over the SocBlitz Forensics client that ships inside the
      SocBlitz Agent package — install the <code>socblitzForensics</code> plugin and complete <em>Forensics → Setup</em>, and this page comes alive.
    </p>
  </EuiCallOut>
);

export const OsLabel = (os?: string) => (os === 'windows' ? 'Windows' : os === 'darwin' ? 'macOS' : os === 'linux' ? 'Linux' : os || '—');
