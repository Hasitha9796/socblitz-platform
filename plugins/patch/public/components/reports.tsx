import React, { useState } from 'react';
import { EuiBasicTable, EuiButton, EuiFlexGroup, EuiFlexItem, EuiPanel, EuiSelect, EuiSpacer, EuiText, EuiTitle, EuiButtonEmpty } from '@elastic/eui';
import { Chart, Settings, Axis, BarSeries, LineSeries, Position, ScaleType, niceTimeFormatter } from '@elastic/charts';
import { PRIORITY_COLOR, SEVERITIES, SEVERITY_COLOR, Severity } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, StatPanel, SevBadge, ago, download, useAsync } from './common';

const Panel = ({ title, children, sub }: { title: string; children: React.ReactNode; sub?: string }) => (
  <EuiPanel hasShadow={false} hasBorder paddingSize="m">
    <EuiTitle size="xs"><h3>{title}</h3></EuiTitle>
    {sub && <EuiText size="xs" color="subdued">{sub}</EuiText>}
    <EuiSpacer size="s" />
    {children}
  </EuiPanel>
);

export const ReportsPage = ({ api, core }: AppDeps) => {
  const [days, setDays] = useState(90);
  const { data, error, reload } = useAsync(() => api.reports(days), [days]);
  const { data: status } = useAsync(() => api.status(), []);
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorCallout error={error} title="Could not load reports" />;
  if (!data) return <Loading />;
  const kevAll = data.mttr_kev;
  const totalFixed = data.remediated;
  const withinAll = SEVERITIES.reduce((a, s) => a + Math.round((data.mttr[s].within_sla_pct * data.mttr[s].count) / 100), 0);
  const slaPct = totalFixed ? Math.round((100 * withinAll) / totalFixed) : undefined;
  const openTotal = data.sla_open.within + data.sla_open.overdue;
  const hist = data.history.map((h) => ({ ...h, t: Date.parse(h.ts) }));
  const refreshIntel = async () => {
    setBusy(true);
    try { await api.refreshIntel(); core.notifications.toasts.addSuccess('Threat intel refreshed — re-scoring in the background'); setTimeout(reload, 4000); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s">
        <EuiFlexItem><EuiText size="s" color="subdued">Remediation performance and posture over time. A remediation is a CVE that left a host (patched, removed, or a reboot into a fixed kernel); MTTR is measured from that host's first detection.</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSelect compressed value={String(days)} onChange={(e) => setDays(Number(e.target.value))} options={[30, 90, 180, 365].map((d) => ({ value: String(d), text: `Last ${d} days` }))} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="exportAction" onClick={() => download(api.exportUrl())}>Export CVE register (CSV)</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <StatPanel title="Findings remediated" value={totalFixed} sub={`in the last ${days} days`} />
        <StatPanel title="Fixed within SLA" value={slaPct === undefined ? '—' : `${slaPct}%`} color={slaPct === undefined ? undefined : slaPct >= 90 ? '#54b399' : slaPct >= 70 ? '#f5a700' : '#bd271e'} />
        <StatPanel title="MTTR critical" value={data.mttr.Critical.count ? `${data.mttr.Critical.avg_days}d` : '—'} sub={data.mttr.Critical.count ? `median ${data.mttr.Critical.median_days}d · ${data.mttr.Critical.count} fixed` : 'none fixed yet'} />
        <StatPanel title="MTTR CISA KEV" value={kevAll.count ? `${kevAll.avg_days}d` : '—'} sub={kevAll.count ? `${kevAll.count} fixed` : 'none fixed yet'} />
        <StatPanel title="Open CVEs past SLA" value={data.sla_open.overdue} color={data.sla_open.overdue ? '#bd271e' : '#54b399'} sub={openTotal ? `${Math.round((100 * data.sla_open.overdue) / openTotal)}% of ${openTotal} open` : undefined} />
        <StatPanel title="Active exceptions" value={data.exceptions.active} sub={`${data.exceptions.expiring_7d} expiring within 7 days`} />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem grow={2}>
          <Panel title="Open CVEs by priority" sub="daily snapshot (excepted CVEs not counted)">
            {hist.length < 2 ? <EuiText size="s" color="subdued">Collecting — one snapshot is written per day ({hist.length} so far).</EuiText> : (
              <Chart size={{ height: 220 }}>
                <Settings showLegend legendPosition={Position.Right} />
                <Axis id="x" position={Position.Bottom} tickFormat={niceTimeFormatter([hist[0].t, hist[hist.length - 1].t])} />
                <Axis id="y" position={Position.Left} />
                {(['P1', 'P2', 'P3', 'P4'] as const).map((p) => (
                  <BarSeries key={p} id={p} name={p} xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="t" yAccessors={[(d: any) => d.priority?.[p] ?? 0]} stackAccessors={['t']} color={PRIORITY_COLOR[p]} data={hist} />
                ))}
              </Chart>
            )}
          </Panel>
        </EuiFlexItem>
        <EuiFlexItem grow={1}>
          <Panel title="Fleet risk & compliance" sub="mean host risk (0–1000) and mean compliance score">
            {hist.length < 2 ? <EuiText size="s" color="subdued">Collecting…</EuiText> : (
              <Chart size={{ height: 220 }}>
                <Settings showLegend legendPosition={Position.Bottom} />
                <Axis id="x" position={Position.Bottom} tickFormat={niceTimeFormatter([hist[0].t, hist[hist.length - 1].t])} />
                <Axis id="risk" position={Position.Left} title="risk" />
                <Axis id="score" groupId="score" position={Position.Right} title="score" domain={{ min: 0, max: 100 }} />
                <LineSeries id="risk" name="fleet risk" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="t" yAccessors={['fleet_risk']} data={hist} color="#bd271e" />
                <LineSeries id="score" groupId="score" name="compliance" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="t" yAccessors={['avg_score']} data={hist} color="#54b399" />
              </Chart>
            )}
          </Panel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem>
          <Panel title="Mean time to remediate by severity" sub={`fixes recorded in the last ${days} days`}>
            <EuiBasicTable tableLayout="auto" items={SEVERITIES.map((s) => ({ s, ...data.mttr[s] }))} columns={[
              { field: 's', name: 'Severity', render: (s: Severity) => <SevBadge severity={s} /> },
              { field: 'count', name: 'Fixed', align: 'right' as const },
              { field: 'avg_days', name: 'Mean (days)', align: 'right' as const, render: (v: number, r: any) => (r.count ? v : '—') },
              { field: 'median_days', name: 'Median', align: 'right' as const, render: (v: number, r: any) => (r.count ? v : '—') },
              { field: 'within_sla_pct', name: 'Within SLA', align: 'right' as const, render: (v: number, r: any) => (r.count ? `${v}%` : '—') },
            ]} />
          </Panel>
        </EuiFlexItem>
        <EuiFlexItem>
          <Panel title="Open findings by age" sub="open CVE × host by first detection (kept by this plugin, so detector re-scans do not reset it); inactive kernels and exceptions left out">
            <Chart size={{ height: 200 }}>
              <Settings showLegend legendPosition={Position.Right} rotation={90} />
              <Axis id="x" position={Position.Left} />
              <Axis id="y" position={Position.Bottom} />
              {(['Critical', 'High', 'Medium', 'Low'] as const).map((s) => (
                <BarSeries key={s} id={s} name={s} xScaleType={ScaleType.Ordinal} yScaleType={ScaleType.Linear} xAccessor="bucket" yAccessors={[s]} stackAccessors={['bucket']} color={SEVERITY_COLOR[s]} data={data.aging} />
              ))}
            </Chart>
          </Panel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <Panel title="Threat intelligence feeds">
        <EuiText size="s">
          {!data.intel.enabled ? 'Disabled in Settings — priorities use CVSS and asset context only.' : (
            <>
              CISA KEV catalog {data.intel.kev_catalog_version ?? ''}: {data.intel.kev_catalog_size ?? '—'} entries, fetched {ago(data.intel.kev_updated_at)} ·{' '}
              FIRST EPSS (model date {data.intel.epss_model_date ?? '—'}): scores for {data.intel.fleet_cves_with_epss ?? 0} fleet CVEs, fetched {ago(data.intel.epss_updated_at)}
              {data.intel.last_error && <EuiText size="s" color="danger">Last error: {data.intel.last_error}</EuiText>}
            </>
          )}
        </EuiText>
        {status?.can_write && data.intel.enabled && <><EuiSpacer size="s" /><EuiButtonEmpty size="s" iconType="refresh" isLoading={busy} onClick={refreshIntel}>Refresh feeds now</EuiButtonEmpty></>}
      </Panel>
    </>
  );
};
