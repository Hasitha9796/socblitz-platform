import React, { useCallback, useEffect, useState } from 'react';
import {
  EuiBadge,
  EuiCallOut,
  EuiCodeBlock,
  EuiEmptyPrompt,
  EuiHealth,
  EuiInMemoryTable,
  EuiLoadingSpinner,
  EuiText,
  EuiToolTip,
  EuiButtonEmpty,
  EuiFlexGroup,
  EuiFlexItem,
  EuiPanel,
  EuiStat,
} from '@elastic/eui';
import type { QueryResult } from '../../common';

/** Digital Forensics timestamps are epoch microseconds. */
export const fromMicros = (us?: number) => (us && us > 0 ? new Date(us / 1000) : undefined);
export const fmtTime = (us?: number) => {
  const d = fromMicros(us);
  return d ? d.toLocaleString() : '—';
};
export const ago = (us?: number) => {
  const d = fromMicros(us);
  if (!d) return '—';
  const s = Math.max(0, Math.round((Date.now() - d.getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};

export const StateBadge = ({ state }: { state: string }) => {
  const s = (state || '').toUpperCase();
  const color =
    s === 'FINISHED' || s === 'STOPPED' ? 'success' : s === 'RUNNING' || s === 'PAUSED' ? 'primary' : s === 'ERROR' ? 'danger' : 'hollow';
  return <EuiBadge color={color}>{s || 'UNKNOWN'}</EuiBadge>;
};

export const OnlineHealth = ({ online, label }: { online: boolean; label?: string }) => (
  <EuiHealth color={online ? 'success' : 'subdued'}>{label ?? (online ? 'online' : 'offline')}</EuiHealth>
);

export const OsBadge = ({ os }: { os?: string }) => {
  const o = (os || '').toLowerCase();
  const label = o === 'windows' ? 'Windows' : o === 'linux' ? 'Linux' : o === 'darwin' ? 'macOS' : os || '—';
  return <EuiBadge color="hollow">{label}</EuiBadge>;
};

export const ErrorCallout = ({ error, title = 'Something went wrong' }: { error?: string | null; title?: string }) =>
  error ? (
    <EuiCallOut title={title} color="danger" iconType="alert">
      <p>{error}</p>
    </EuiCallOut>
  ) : null;

export const Loading = ({ text = 'Loading…' }: { text?: string }) => (
  <EuiFlexGroup alignItems="center" gutterSize="s">
    <EuiFlexItem grow={false}>
      <EuiLoadingSpinner size="m" />
    </EuiFlexItem>
    <EuiFlexItem grow={false}>
      <EuiText size="s" color="subdued">
        {text}
      </EuiText>
    </EuiFlexItem>
  </EuiFlexGroup>
);

/** Small async-state hook: `const {data, error, loading, reload} = useAsync(() => api.x(), [dep])`. */
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = [], opts: { auto?: boolean; intervalMs?: number } = {}) {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(opts.auto !== false);
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setData(await fn());
      setError(null);
    } catch (e: any) {
      setError(e?.message ?? String(e));
    } finally {
      setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    if (opts.auto === false) return;
    reload();
    if (opts.intervalMs) {
      const t = setInterval(reload, opts.intervalMs);
      return () => clearInterval(t);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload]);
  return { data, error, loading, reload, setData };
}

const renderCell = (v: unknown) => {
  if (v === null || v === undefined) return <EuiText size="xs" color="subdued">—</EuiText>;
  if (typeof v === 'object') {
    const json = JSON.stringify(v);
    return (
      <EuiToolTip content={<EuiCodeBlock language="json" paddingSize="s" fontSize="s" isCopyable>{JSON.stringify(v, null, 2)}</EuiCodeBlock>}>
        <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{json.length > 120 ? `${json.slice(0, 120)}…` : json}</span>
      </EuiToolTip>
    );
  }
  const s = String(v);
  return s.length > 200 ? (
    <EuiToolTip content={s}>
      <span>{s.slice(0, 200)}…</span>
    </EuiToolTip>
  ) : (
    <span>{s}</span>
  );
};

/** Generic table for any VQL result set: columns come from the result itself. */
export const ResultsTable = ({ result, emptyText = 'No rows.' }: { result?: QueryResult; emptyText?: string }) => {
  if (!result) return null;
  const columns = result.columns.length ? result.columns : result.rows[0] ? Object.keys(result.rows[0]) : [];
  if (!result.rows.length) {
    return (
      <>
        <EuiEmptyPrompt iconType="tableDensityNormal" title={<h4>{emptyText}</h4>} titleSize="xs" />
        {result.log ? <EuiCodeBlock fontSize="s" paddingSize="s">{result.log}</EuiCodeBlock> : null}
      </>
    );
  }
  return (
    <>
      <EuiInMemoryTable
        items={result.rows.map((r, i) => ({ __i: i, ...r }))}
        itemId="__i"
        columns={columns.map((c) => ({ field: c, name: c, sortable: true, truncateText: false, render: renderCell }))}
        pagination={{ initialPageSize: 25, pageSizeOptions: [10, 25, 50, 100] }}
        sorting={true}
        search={{ box: { incremental: true } }}
        tableLayout="auto"
        compressed
      />
      {result.log ? (
        <EuiCodeBlock fontSize="s" paddingSize="s" overflowHeight={160}>
          {result.log}
        </EuiCodeBlock>
      ) : null}
    </>
  );
};

export const StatPanel = ({ title, value, color, onClick }: { title: string; value: React.ReactNode; color?: string; onClick?: () => void }) => (
  <EuiFlexItem>
    <EuiPanel paddingSize="m" hasShadow={false} hasBorder onClick={onClick} style={onClick ? { cursor: 'pointer' } : undefined}>
      <EuiStat title={value} description={title} titleColor={color as any} titleSize="m" />
    </EuiPanel>
  </EuiFlexItem>
);

export const CopyableId = ({ id }: { id: string }) => (
  <EuiToolTip content="Copy">
    <EuiButtonEmpty
      size="xs"
      iconType="copy"
      flush="left"
      onClick={() => navigator.clipboard?.writeText(id)}
      style={{ fontFamily: 'monospace' }}
    >
      {id}
    </EuiButtonEmpty>
  </EuiToolTip>
);
