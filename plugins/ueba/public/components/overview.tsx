import React from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiBasicTable, EuiButton, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiPanel, EuiSpacer, EuiText, EuiTitle, EuiLink, EuiBadge, EuiHealth,
} from '@elastic/eui';
import { Chart, Settings, Axis, BarSeries, Position, ScaleType, niceTimeFormatter } from '@elastic/charts';
import { Anomaly, ANOMALY_LABEL, BAND_COLOR, EntityScore, EntityType } from '../../common';
import type { AppDeps } from './app';
import { Cell, EntityCell, ErrorCallout, Loading, StatPanel, ScoreBar, SeverityBadge, ago, nowrapCell, useAsync } from './common';

/** Side-by-side panels get their own row only while both still fit. */
const HALF: React.CSSProperties = { minWidth: 'min(100%, 520px)' };

const TopTable = ({ title, items, type, history }: { title: string; items: EntityScore[]; type: EntityType; history: any }) => (
  <EuiPanel hasShadow={false} hasBorder paddingSize="m">
    <EuiTitle size="xs"><h3>{title}</h3></EuiTitle>
    <EuiSpacer size="s" />
    {items.length === 0 ? <EuiText size="s" color="subdued">Nothing scored yet.</EuiText> : (
      <EuiBasicTable
        items={items}
        columns={[
          { field: 'name', name: type === 'ip' ? 'IP' : type === 'host' ? 'Host' : 'User', width: '32%', ...nowrapCell,
            render: (n: string, e: EntityScore) => (
              <EntityCell name={n} onClick={() => history.push(`/entities/${e.type}/${encodeURIComponent(n)}`)} watchlisted={e.watchlisted} />) },
          { field: 'score', name: 'Risk', width: '130px', render: (s: number, e: EntityScore) => <ScoreBar score={s} band={e.band} /> },
          { field: 'alerts_24h', name: '24h', width: '55px', align: 'right' as const },
          { field: 'top_rules', name: 'Top detection', ...nowrapCell, render: (r: EntityScore['top_rules']) => {
            const t = r[0] ? `${r[0].description} (L${r[0].level})` : '—';
            return <Cell title={t}>{t}</Cell>;
          } },
        ]}
      />
    )}
  </EuiPanel>
);

export const OverviewPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const { data, error, loading, reload } = useAsync(() => api.overview(), [], { intervalMs: 60000 });
  const [refreshing, setRefreshing] = React.useState(false);
  const refresh = async () => {
    setRefreshing(true);
    try { await api.refresh(); core.notifications.toasts.addSuccess('Refresh started — scores update in the background'); setTimeout(reload, 8000); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setRefreshing(false); }
  };
  if (error) return <ErrorCallout error={error} title="Could not load the UEBA overview" />;
  if (!data) return <Loading text="Loading risk overview…" />;
  const st = data.status;
  return (
    <>
      {st.last_error && <><EuiCallOut color="warning" iconType="alert" title="The last refresh failed">{st.last_error}</EuiCallOut><EuiSpacer size="s" /></>}
      {!st.last_refresh && !st.last_error && <><EuiCallOut color="primary" iconType="clock" title="First scoring run pending">The engine scores every entity on a schedule; the first run starts shortly after the dashboard starts{st.next_refresh ? ` (next: ${ago(st.next_refresh).replace('ago', 'from now')})` : ''}.</EuiCallOut><EuiSpacer size="s" /></>}
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem><EuiText size="xs" color="subdued">
          <EuiHealth color={st.running ? 'warning' : st.last_error ? 'danger' : 'success'}>{st.running ? 'refreshing…' : `scored ${ago(st.last_refresh)}`}</EuiHealth>
          {' · '}{st.entities} entities · pattern <code>{st.alerts_pattern}</code>{st.last_duration_ms ? ` · last run ${(st.last_duration_ms / 1000).toFixed(1)}s` : ''}
        </EuiText></EuiFlexItem>
        {st.can_write && <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={refresh} isLoading={refreshing || st.running}>Refresh now</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <StatPanel title="Critical" value={data.bands.critical} color={BAND_COLOR.critical} onClick={() => history.push('/entities?band=critical')} />
        <StatPanel title="High" value={data.bands.high} color={BAND_COLOR.high} onClick={() => history.push('/entities?band=high')} />
        <StatPanel title="Medium" value={data.bands.medium} onClick={() => history.push('/entities?band=medium')} />
        <StatPanel title="Anomalies (24h)" value={data.anomalies_24h} onClick={() => history.push('/anomalies')} />
        <StatPanel title="Users / hosts / IPs" value={`${data.entities.user} / ${data.entities.host} / ${data.entities.ip}`} onClick={() => history.push('/entities')} />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem grow={2} style={HALF}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Entities per risk band over time</h3></EuiTitle>
            <EuiSpacer size="s" />
            {data.trend.length < 2 ? <EuiText size="s" color="subdued">Trend appears after a few refreshes.</EuiText> : (
              <Chart size={{ height: 200 }}>
                <Settings showLegend legendPosition={Position.Right} />
                <Axis id="t" position={Position.Bottom} tickFormat={niceTimeFormatter([Date.parse(data.trend[0].ts), Date.parse(data.trend[data.trend.length - 1].ts)])} />
                <Axis id="y" position={Position.Left} />
                {(['critical', 'high', 'medium', 'low'] as const).map((b) => (
                  <BarSeries key={b} id={b} name={b} color={BAND_COLOR[b]} xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="x" yAccessors={['y']} stackAccessors={['x']}
                    data={data.trend.map((t) => ({ x: Date.parse(t.ts), y: t[b] }))} />
                ))}
              </Chart>
            )}
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={1} style={{ minWidth: 'min(100%, 280px)' }}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Anomalies in the last 24h</h3></EuiTitle>
            <EuiSpacer size="s" />
            {Object.keys(data.anomalies_by_kind).length === 0 ? <EuiText size="s" color="subdued">None detected.</EuiText> :
              Object.entries(data.anomalies_by_kind).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0)).map(([k, v]) => (
                <EuiFlexGroup key={k} gutterSize="s" responsive={false} justifyContent="spaceBetween">
                  <EuiFlexItem><EuiLink onClick={() => history.push(`/anomalies?kind=${k}`)}>{(ANOMALY_LABEL as any)[k] ?? k}</EuiLink></EuiFlexItem>
                  <EuiFlexItem grow={false}><EuiBadge>{v}</EuiBadge></EuiFlexItem>
                </EuiFlexGroup>
              ))}
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem style={HALF}><TopTable title="Riskiest users" items={data.top.user} type="user" history={history} /></EuiFlexItem>
        <EuiFlexItem style={HALF}><TopTable title="Riskiest hosts" items={data.top.host} type="host" history={history} /></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem style={HALF}><TopTable title="Riskiest external IPs" items={data.top.ip} type="ip" history={history} /></EuiFlexItem>
        <EuiFlexItem style={HALF}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Open anomalies</h3></EuiTitle>
            <EuiSpacer size="s" />
            {data.recent_anomalies.length === 0 ? <EuiText size="s" color="subdued">No open anomalies in the last 24h.</EuiText> : (
              <EuiBasicTable
                items={data.recent_anomalies}
                columns={[
                  { field: 'severity', name: '', width: '85px', render: (s: Anomaly['severity']) => <SeverityBadge severity={s} /> },
                  { field: 'entity', name: 'Entity', width: '30%', ...nowrapCell,
                    render: (n: string, a: Anomaly) => (
                      <EntityCell name={n} type={a.entity_type} icon onClick={() => history.push(`/entities/${a.entity_type}/${encodeURIComponent(n)}`)} />) },
                  { field: 'summary', name: 'What', truncateText: true },
                  { field: 'timestamp', name: 'When', width: '80px', ...nowrapCell, render: (t: string) => <Cell>{ago(t)}</Cell> },
                ]}
              />
            )}
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      {data.watchlist_hits.length > 0 && (
        <>
          <EuiSpacer size="m" />
          <TopTable title="Watchlist" items={data.watchlist_hits} type="user" history={history} />
        </>
      )}
    </>
  );
};
