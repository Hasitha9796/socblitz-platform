import React, { useCallback, useEffect, useState } from 'react';
import { EuiBadge, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiLink, EuiLoadingSpinner, EuiPanel, EuiStat, EuiText, EuiIcon, EuiToolTip } from '@elastic/eui';
import { Band, BAND_COLOR, EntityType, Severity } from '../../common';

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

export const StatPanel = ({ title, value, color, onClick }: { title: string; value: React.ReactNode; color?: string; onClick?: () => void }) => (
  <EuiFlexItem style={{ minWidth: 'min(100%, 180px)' }}>
    <EuiPanel paddingSize="m" hasShadow={false} hasBorder onClick={onClick} style={onClick ? { cursor: 'pointer' } : undefined}>
      <EuiStat title={<span className="socblitzUebaNoWrapText">{value}</span>} description={title} titleColor={color as any} titleSize="m" />
    </EuiPanel>
  </EuiFlexItem>
);

/**
 * Table and layout styling the EUI/OUI defaults get wrong for this app.
 *
 * Every column with a custom `render` is marked `textOnly: false` by
 * EuiBasicTable, which lands `.ouiTableCellContent--overflowingContent`
 * (`white-space: normal; word-break: break-word`) on the cell and beats the
 * nowrap that `truncateText` asks for. In a narrow column — the two tables
 * side by side on the overview, or the entity list with its many fixed
 * columns — an IP address or a host name is then chopped mid-token and the
 * fragments stack vertically. Columns that show an identifier pass
 * {@link nowrapCell} (textOnly + truncateText) and render through
 * {@link Cell} so the value stays on one line and ellipsises instead; this
 * rule is the safety net for anything that is still rendered by hand.
 *
 * Note `truncateText` only works with the default fixed table layout —
 * `tableLayout="auto"` silently disables it, which is why no table here asks
 * for auto any more.
 */
export const UebaStyles = () => (
  <style>{`
    .socblitzUebaApp .socblitzUebaCell {
      display: inline-block;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      vertical-align: bottom;
      white-space: nowrap;
      word-break: normal !important;
      overflow-wrap: normal !important;
    }
    .socblitzUebaApp .socblitzUebaCell > .ouiBadge,
    .socblitzUebaApp .socblitzUebaCell > .euiBadge { vertical-align: baseline; }
    /* last resort for cells rendered without <Cell>: break only where needed,
       never between every character of an address */
    .socblitzUebaApp .ouiTableCellContent--overflowingContent,
    .socblitzUebaApp .euiTableCellContent--overflowingContent { word-break: break-word; }
    /* a table narrower than its columns scrolls itself instead of the page */
    .socblitzUebaApp .socblitzUebaScroll { overflow-x: auto; }
    .socblitzUebaApp .socblitzUebaNoWrapText { white-space: nowrap; }
  `}</style>
);

/** Column props for a cell that must stay on one line and ellipsise. */
export const nowrapCell = { truncateText: true, textOnly: true } as const;

/** One-line cell content; the full value stays available on hover. */
export const Cell = ({ children, title }: { children: React.ReactNode; title?: string }) => (
  <span className="socblitzUebaCell" title={title}>{children}</span>
);

/** Clickable entity name/IP — one line, ellipsised, full value on hover. */
export const EntityCell = ({ name, type, onClick, icon, watchlisted, suffix }: {
  name: string; type?: EntityType; onClick: () => void; icon?: boolean; watchlisted?: boolean; suffix?: string;
}) => (
  <Cell title={suffix ? `${name} ${suffix}` : name}>
    {icon && type && <><TypeIcon type={type} /> </>}
    <EuiLink onClick={onClick}>{name}</EuiLink>
    {suffix ? ` ${suffix}` : null}
    {watchlisted && <> <EuiBadge color="hollow" iconType="eye">watch</EuiBadge></>}
  </Cell>
);

export const BandBadge = ({ band }: { band: Band }) => (
  <EuiBadge color={BAND_COLOR[band]} style={{ color: band === 'medium' || band === 'high' ? '#000' : undefined }}>{band}</EuiBadge>
);

/** 0-100 score as a coloured bar with the number. */
export const ScoreBar = ({ score, band }: { score: number; band: Band }) => (
  <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
    <EuiFlexItem grow={false} style={{ width: 34, textAlign: 'right' }}><strong>{score}</strong></EuiFlexItem>
    <EuiFlexItem>
      <div style={{ background: 'rgba(128,128,128,0.15)', borderRadius: 3, height: 8, width: '100%', minWidth: 60 }}>
        <div style={{ background: BAND_COLOR[band], borderRadius: 3, height: 8, width: `${Math.max(2, score)}%` }} />
      </div>
    </EuiFlexItem>
  </EuiFlexGroup>
);

export const SeverityBadge = ({ severity }: { severity: Severity }) => (
  <EuiBadge color={severity === 'high' ? 'danger' : severity === 'medium' ? 'warning' : 'hollow'}>{severity}</EuiBadge>
);

export const TypeIcon = ({ type }: { type: EntityType }) => (
  <EuiToolTip content={type}><EuiIcon type={type === 'user' ? 'user' : type === 'host' ? 'compute' : 'globe'} /></EuiToolTip>
);

export const ago = (iso?: string) => {
  if (!iso) return '—';
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
};

export const fmtTs = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '—');
