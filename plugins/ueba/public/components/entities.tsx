import React, { useMemo, useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiInMemoryTable, EuiButtonGroup, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiSwitch } from '@elastic/eui';
import { BANDS, Band, EntityScore, EntityType } from '../../common';
import type { AppDeps } from './app';
import { BandBadge, Cell, EntityCell, ErrorCallout, ScoreBar, TypeIcon, ago, nowrapCell, useAsync } from './common';

export const EntitiesPage = ({ api }: AppDeps) => {
  const history = useHistory();
  const params = new URLSearchParams(useLocation().search);
  const [type, setType] = useState<EntityType | 'all'>((params.get('type') as any) || 'all');
  const [band, setBand] = useState<Band | 'all'>((params.get('band') as any) || 'all');
  const [search, setSearch] = useState(params.get('q') || '');
  const [watchOnly, setWatchOnly] = useState(false);
  const { data, error, loading } = useAsync(
    () => api.entities({ type: type === 'all' ? undefined : type, band: band === 'all' ? undefined : band, search, watchlisted: watchOnly || undefined, limit: 1000 }),
    [type, band, search, watchOnly]
  );
  const items = useMemo(() => data ?? [], [data]);
  const columns = [
    { field: 'type', name: '', width: '32px', render: (t: EntityType) => <TypeIcon type={t} /> },
    { field: 'name', name: 'Entity', width: '18%', sortable: true, ...nowrapCell, render: (n: string, e: EntityScore) => (
      <EntityCell name={n} onClick={() => history.push(`/entities/${e.type}/${encodeURIComponent(n)}`)} watchlisted={e.watchlisted} />) },
    { field: 'score', name: 'Risk', width: '150px', sortable: true, render: (s: number, e: EntityScore) => <ScoreBar score={s} band={e.band} /> },
    { field: 'band', name: 'Band', width: '85px', sortable: true, render: (b: Band) => <BandBadge band={b} /> },
    { field: 'alerts', name: 'Alerts', width: '75px', align: 'right' as const, sortable: true },
    { field: 'alerts_24h', name: '24h', width: '60px', align: 'right' as const, sortable: true },
    { field: 'max_level', name: 'Max lvl', width: '80px', align: 'right' as const, sortable: true },
    { field: 'anomalies_open', name: 'Anomalies', width: '95px', align: 'right' as const, sortable: true },
    { field: 'tactics', name: 'Tactics', width: '14%', ...nowrapCell, render: (t: string[]) => {
      const v = t.length ? t.join(', ') : '—';
      return <Cell title={v}>{v}</Cell>;
    } },
    { field: 'related', name: 'Related', width: '14%', ...nowrapCell, render: (r: string[]) => {
      const v = r.slice(0, 4).join(', ') + (r.length > 4 ? ` +${r.length - 4}` : '') || '—';
      return <Cell title={r.join(', ')}>{v}</Cell>;
    } },
    { field: 'last_seen', name: 'Last seen', width: '95px', sortable: true, ...nowrapCell, render: (t: string) => <Cell>{ago(t)}</Cell> },
  ];
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} wrap>
        <EuiFlexItem grow={false}>
          <EuiButtonGroup legend="Type" buttonSize="compressed" idSelected={type} onChange={(id) => setType(id as any)}
            options={[{ id: 'all', label: 'All' }, { id: 'user', label: 'Users' }, { id: 'host', label: 'Hosts' }, { id: 'ip', label: 'IPs' }]} />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButtonGroup legend="Band" buttonSize="compressed" idSelected={band} onChange={(id) => setBand(id as any)}
            options={[{ id: 'all', label: 'Any risk' }, ...BANDS.map((b) => ({ id: b, label: b }))]} />
        </EuiFlexItem>
        <EuiFlexItem><EuiFieldSearch compressed fullWidth placeholder="Search entity or related name…" value={search} onChange={(e) => setSearch(e.target.value)} incremental /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSwitch compressed label="Watchlist only" checked={watchOnly} onChange={(e) => setWatchOnly(e.target.checked)} /></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiText size="xs" color="subdued">{loading ? 'Loading…' : `${items.length} entities`}</EuiText>
      <EuiSpacer size="xs" />
      <div className="socblitzUebaScroll">
        <EuiInMemoryTable items={items} columns={columns} loading={loading && !data} sorting={{ sort: { field: 'score', direction: 'desc' } }} pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 250] }} />
      </div>
    </>
  );
};
