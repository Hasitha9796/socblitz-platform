import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiBadge, EuiButton, EuiButtonEmpty, EuiCallOut, EuiDescriptionList, EuiFlexGroup, EuiFlexItem, EuiInMemoryTable, EuiLink, EuiPanel, EuiSpacer, EuiText, EuiTitle,
  EuiFieldText, EuiHealth,
} from '@elastic/eui';
import { Chart, Settings, Axis, BarSeries, LineSeries, Position, ScaleType, niceTimeFormatter } from '@elastic/charts';
import { Anomaly, ANOMALY_LABEL, BAND_COLOR, EntityType } from '../../common';
import type { AppDeps } from './app';
import { BandBadge, Cell, EntityCell, ErrorCallout, Loading, SeverityBadge, TypeIcon, ago, fmtTs, nowrapCell, useAsync } from './common';

export const EntityPage = ({ api, core, type, name }: AppDeps & { type: EntityType; name: string }) => {
  const history = useHistory();
  const { data, error, reload } = useAsync(() => api.entity(type, name), [type, name]);
  const status = useAsync(() => api.status(), []);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorCallout error={error} title={`Could not load ${name}`} />;
  if (!data) return <Loading text={`Loading ${name}…`} />;
  const e = data.entity;
  const canWrite = status.data?.can_write;
  const toggleWatch = async () => {
    setBusy(true);
    try {
      if (data.watchlist) { await api.unwatch(data.watchlist.id); core.notifications.toasts.addSuccess(`${name} removed from the watchlist`); }
      else { await api.watch(type, name, note); core.notifications.toasts.addSuccess(`${name} added to the watchlist`); }
      reload();
    } catch (err: any) { core.notifications.toasts.addDanger(err.message); } finally { setBusy(false); }
  };
  const ack = async (a: Anomaly) => {
    try { await api.ack(a.id, a.status === 'open'); reload(); } catch (err: any) { core.notifications.toasts.addDanger(err.message); }
  };
  const discover = `${core.http.basePath.prepend('/app/data-explorer/discover')}#?_g=(time:(from:now-7d,to:now))&_q=(query:(language:kuery,query:'${encodeURIComponent(
    type === 'host' ? `agent.name:"${name}"` : type === 'ip' ? `data.srcip:"${name}"` : e.aliases.map((a) => `data.dstuser:"${a}" or data.srcuser:"${a}" or data.win.eventdata.targetUserName:"${a}"`).join(' or ')
  )}'))`;
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="m" responsive={false}>
        <EuiFlexItem grow={false}><EuiButtonEmpty iconType="arrowLeft" onClick={() => history.push('/entities')}>Entities</EuiButtonEmpty></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiTitle size="m"><h2><TypeIcon type={type} /> {name}</h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><BandBadge band={e.band} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiTitle size="m"><h2 style={{ color: BAND_COLOR[e.band] }}>{e.score}<EuiText size="xs" color="subdued" style={{ display: 'inline' }}> /100</EuiText></h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem />
        <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="discoverApp" href={discover} target="_blank">Open in Discover</EuiButtonEmpty></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="securityApp" href={core.http.basePath.prepend('/app/wazuh-case-management')} target="_blank">Case management</EuiButtonEmpty></EuiFlexItem>
        {canWrite && (
          <EuiFlexItem grow={false}>
            <EuiFlexGroup gutterSize="xs" responsive={false}>
              {!data.watchlist && <EuiFlexItem><EuiFieldText compressed placeholder="note (optional)" value={note} onChange={(ev) => setNote(ev.target.value)} /></EuiFlexItem>}
              <EuiFlexItem grow={false}><EuiButton size="s" iconType={data.watchlist ? 'eyeClosed' : 'eye'} onClick={toggleWatch} isLoading={busy} fill={!data.watchlist}>{data.watchlist ? 'Unwatch' : 'Watch'}</EuiButton></EuiFlexItem>
            </EuiFlexGroup>
          </EuiFlexItem>
        )}
      </EuiFlexGroup>
      {data.watchlist && <><EuiSpacer size="s" /><EuiCallOut size="s" color="primary" iconType="eye" title={`On the watchlist since ${fmtTs(data.watchlist.added_at)} by ${data.watchlist.added_by}${data.watchlist.note ? ` — ${data.watchlist.note}` : ''}`} /></>}
      {!e.computed_at && <><EuiSpacer size="s" /><EuiCallOut size="s" color="warning" title="Not scored" iconType="iInCircle">This entity has no alerts in the scoring window, or the engine has not run since it appeared.</EuiCallOut></>}
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem grow={1} style={{ minWidth: 'min(100%, 340px)' }}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Why this score</h3></EuiTitle>
            <EuiSpacer size="s" />
            <EuiDescriptionList compressed type="responsiveColumn" listItems={[
              { title: 'Alert mass (decayed)', description: String(e.raw) },
              ...e.bonus.map((b) => ({ title: `+${b.points}`, description: b.reason })),
              { title: 'Alerts in window', description: `${e.alerts} (${e.alerts_24h} in 24h), max level ${e.max_level}` },
              { title: 'By level', description: Object.entries(e.by_level).sort((a, b) => Number(b[0]) - Number(a[0])).map(([l, c]) => `L${l}: ${c}`).join(' · ') || '—' },
              { title: 'MITRE tactics', description: e.tactics.join(', ') || '—' },
              { title: 'Logins', description: `${e.auth_success} successful · ${e.auth_failed} failed` },
              { title: 'Countries', description: e.countries.join(', ') || '—' },
              { title: type === 'user' ? 'Hosts' : 'Users', description: e.related.length ? e.related.map((r) => <span key={r}><EuiLink onClick={() => history.push(`/entities/${type === 'user' ? 'host' : 'user'}/${encodeURIComponent(r)}`)}>{r}</EuiLink>{' '}</span>) : '—' },
              { title: 'Seen', description: e.first_seen ? `${fmtTs(e.first_seen)} → ${ago(e.last_seen)}` : '—' },
              { title: 'Aliases', description: e.aliases.join(', ') },
            ]} />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={2} style={{ minWidth: 'min(100%, 420px)' }}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Risk over time</h3></EuiTitle>
            <EuiSpacer size="s" />
            {data.trend.length < 2 ? <EuiText size="s" color="subdued">The trend appears after a few refreshes with a score above the low band.</EuiText> : (
              <Chart size={{ height: 160 }}>
                <Settings showLegend={false} />
                <Axis id="t" position={Position.Bottom} tickFormat={niceTimeFormatter([Date.parse(data.trend[0].computed_at), Date.parse(data.trend[data.trend.length - 1].computed_at)])} />
                <Axis id="y" position={Position.Left} domain={{ min: 0, max: 100 }} />
                <LineSeries id="score" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="x" yAccessors={['y']} color={BAND_COLOR[e.band]}
                  data={data.trend.map((t) => ({ x: Date.parse(t.computed_at), y: t.score }))} />
              </Chart>
            )}
            <EuiSpacer size="m" />
            <EuiFlexGroup gutterSize="m">
              <EuiFlexItem>
                <EuiText size="xs"><strong>Alerts per day</strong></EuiText>
                <Chart size={{ height: 120 }}>
                  <Settings showLegend={false} />
                  <Axis id="d" position={Position.Bottom} tickFormat={(v) => new Date(v).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })} />
                  <Axis id="c" position={Position.Left} />
                  <BarSeries id="daily" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="x" yAccessors={['y']} data={data.daily.map((d) => ({ x: Date.parse(d.ts), y: d.count }))} />
                </Chart>
              </EuiFlexItem>
              <EuiFlexItem>
                <EuiText size="xs"><strong>Hour of day</strong> <EuiText size="xs" color="subdued" style={{ display: 'inline' }}>({tz})</EuiText></EuiText>
                <Chart size={{ height: 120 }}>
                  <Settings showLegend={false} />
                  <Axis id="h" position={Position.Bottom} />
                  <Axis id="hc" position={Position.Left} />
                  <BarSeries id="hourly" xScaleType={ScaleType.Linear} yScaleType={ScaleType.Linear} xAccessor="x" yAccessors={['y']} data={data.hourly.map((c, h) => ({ x: h, y: c }))} />
                </Chart>
              </EuiFlexItem>
            </EuiFlexGroup>
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiPanel hasShadow={false} hasBorder paddingSize="m">
        <EuiTitle size="xs"><h3>Anomalies</h3></EuiTitle>
        <EuiSpacer size="s" />
        {data.anomalies.length === 0 ? <EuiText size="s" color="subdued">No behaviour anomalies recorded for this entity.</EuiText> : (
          <div className="socblitzUebaScroll">
            <EuiInMemoryTable
              items={data.anomalies}
              columns={[
                { field: 'severity', name: '', width: '85px', render: (s: Anomaly['severity']) => <SeverityBadge severity={s} /> },
                { field: 'kind', name: 'Kind', width: '180px', ...nowrapCell, render: (k: Anomaly['kind']) => {
                  const v = ANOMALY_LABEL[k] ?? k;
                  return <Cell title={v}>{v}</Cell>;
                } },
                { field: 'summary', name: 'What', truncateText: true },
                { field: 'timestamp', name: 'When', width: '155px', ...nowrapCell, render: (t: string) => <Cell>{fmtTs(t)}</Cell> },
                { field: 'status', name: 'Status', width: '160px', ...nowrapCell, render: (s: string, a: Anomaly) => s === 'open' ? <EuiHealth color="warning">open</EuiHealth> : <Cell title={`acknowledged by ${a.acknowledged_by}`}><EuiHealth color="subdued">ack by {a.acknowledged_by}</EuiHealth></Cell> },
                ...(canWrite ? [{ name: '', width: '115px', render: (a: Anomaly) => <EuiButtonEmpty size="xs" onClick={() => ack(a)}>{a.status === 'open' ? 'Acknowledge' : 'Reopen'}</EuiButtonEmpty> }] : []),
              ]}
              pagination={{ initialPageSize: 10 }}
            />
          </div>
        )}
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiPanel hasShadow={false} hasBorder paddingSize="m">
        <EuiTitle size="xs"><h3>Contributing alerts <EuiText size="xs" color="subdued" style={{ display: 'inline' }}>(highest level first, up to 150)</EuiText></h3></EuiTitle>
        <EuiSpacer size="s" />
        <div className="socblitzUebaScroll">
          <EuiInMemoryTable
            items={data.alerts}
            columns={[
              { field: 'timestamp', name: 'Time', width: '155px', sortable: true, ...nowrapCell, render: (t: string) => <Cell>{fmtTs(t)}</Cell> },
              { field: 'level', name: 'Lvl', width: '60px', sortable: true, render: (l: number) => <EuiBadge color={l >= 12 ? 'danger' : l >= 7 ? 'warning' : 'hollow'}>{l}</EuiBadge> },
              { field: 'rule_id', name: 'Rule', width: '85px', truncateText: true },
              { field: 'description', name: 'Description', truncateText: true },
              { field: 'tactic', name: 'Tactic', width: '140px', truncateText: true },
              { field: 'agent', name: 'Agent', width: '140px', ...nowrapCell,
                render: (a: string) => a ? <EntityCell name={a} onClick={() => history.push(`/entities/host/${encodeURIComponent(a.toLowerCase())}`)} /> : '—' },
              { field: 'user', name: 'User', width: '125px', truncateText: true },
              { field: 'srcip', name: 'Source IP', width: '165px', ...nowrapCell,
                render: (ip: string, a: any) => ip ? <EntityCell name={ip} onClick={() => history.push(`/entities/ip/${encodeURIComponent(ip)}`)} suffix={a.country || undefined} /> : '—' },
            ]}
            pagination={{ initialPageSize: 25 }}
            sorting={{ sort: { field: 'level', direction: 'desc' } }}
            search={{ box: { incremental: true, placeholder: 'Filter alerts…' } }}
          />
        </div>
      </EuiPanel>
    </>
  );
};
