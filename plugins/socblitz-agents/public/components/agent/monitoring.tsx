import React, { useState } from 'react';
import {
  EuiFlexGroup, EuiFlexItem, EuiSelect, EuiSpacer, EuiText, EuiPanel, EuiStat, EuiCallOut, EuiButton, EuiTitle,
} from '@elastic/eui';
import {
  Chart, Settings, Axis, AreaSeries, Position, ScaleType, niceTimeFormatter, LineSeries,
} from '@elastic/charts';
import type { AgentCtx } from '../agent_detail';
import type { RemoteClient, StatsSample } from '../../../common';
import { useAsync, Loading, ErrorCallout, humanSize, humanDuration, PctBadge, ago } from '../common';

const RANGES = [
  { text: 'Last hour', value: '1' },
  { text: 'Last 6 hours', value: '6' },
  { text: 'Last 24 hours', value: '24' },
  { text: 'Last 7 days', value: '168' },
];

/** Per-endpoint resource history from SocBlitz.Monitor.Stats samples. */
export const AgentMonitoring = ({ client, remote }: AgentCtx & { client: RemoteClient }) => {
  const [hours, setHours] = useState('24');
  const { data, error, loading } = useAsync(() => remote.stats(client.client_id, Number(hours)), [client.client_id, hours], { intervalMs: 60000 });
  const samples = data ?? [];
  const latest = samples.length ? samples[samples.length - 1] : undefined;
  const fmt = samples.length ? niceTimeFormatter([samples[0].timestamp * 1000, samples[samples.length - 1].timestamp * 1000]) : (n: number) => String(n);

  const cpuData = samples.map((s) => ({ t: s.timestamp * 1000, v: s.cpu_percent }));
  const memData = samples.map((s) => ({ t: s.timestamp * 1000, v: s.mem_used_percent }));
  const mounts = Array.from(new Set(samples.flatMap((s) => s.disks.map((d) => d.mount))));
  const diskData = samples.flatMap((s) => s.disks.map((d) => ({ t: s.timestamp * 1000, mount: d.mount, v: d.used_percent })));

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiSelect options={RANGES} value={hours} onChange={(e) => setHours(e.target.value)} compressed prepend="Range" />
        </EuiFlexItem>
        <EuiFlexItem />
        {latest ? <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">Last sample {ago(latest.timestamp * 1000)} · uptime {humanDuration(latest.uptime)}</EuiText></EuiFlexItem> : null}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} title="Could not read samples" />
      {loading && !data ? (
        <Loading text="Loading samples…" />
      ) : !samples.length ? (
        <EuiCallOut title="No samples for this endpoint yet" color="primary" iconType="clock" size="s">
          <p>Resource sampling is a fleet-wide setting. Enable it on the <strong>Monitoring</strong> tab; a sample then arrives each interval.</p>
        </EuiCallOut>
      ) : (
        <>
          <EuiFlexGroup gutterSize="m" wrap>
            <EuiFlexItem>
              <EuiPanel hasBorder hasShadow={false} paddingSize="m">
                <EuiStat title={<PctBadge pct={latest?.cpu_percent} />} description="CPU now" titleSize="m" />
              </EuiPanel>
            </EuiFlexItem>
            <EuiFlexItem>
              <EuiPanel hasBorder hasShadow={false} paddingSize="m">
                <EuiStat title={<PctBadge pct={latest?.mem_used_percent} />} description={`Memory ${latest ? `(${humanSize(latest.mem_used)} / ${humanSize(latest.mem_total)})` : ''}`} titleSize="m" />
              </EuiPanel>
            </EuiFlexItem>
            {(latest?.disks ?? []).map((d) => (
              <EuiFlexItem key={d.mount}>
                <EuiPanel hasBorder hasShadow={false} paddingSize="m">
                  <EuiStat title={<PctBadge pct={d.used_percent} />} description={`Disk ${d.mount} (${humanSize(d.used)} / ${humanSize(d.total)})`} titleSize="m" />
                </EuiPanel>
              </EuiFlexItem>
            ))}
          </EuiFlexGroup>
          <EuiSpacer size="m" />
          <ChartPanel title="CPU %">
            <Chart size={{ height: 200 }}>
              <Settings showLegend={false} />
              <Axis id="t" position={Position.Bottom} tickFormat={fmt} />
              <Axis id="l" position={Position.Left} domain={{ min: 0, max: 100 }} tickFormat={(v) => `${v}%`} />
              <AreaSeries id="cpu" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="t" yAccessors={['v']} data={cpuData} />
            </Chart>
          </ChartPanel>
          <EuiSpacer size="m" />
          <ChartPanel title="Memory used %">
            <Chart size={{ height: 200 }}>
              <Settings showLegend={false} />
              <Axis id="t2" position={Position.Bottom} tickFormat={fmt} />
              <Axis id="l2" position={Position.Left} domain={{ min: 0, max: 100 }} tickFormat={(v) => `${v}%`} />
              <AreaSeries id="mem" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="t" yAccessors={['v']} data={memData} />
            </Chart>
          </ChartPanel>
          {mounts.length ? (
            <>
              <EuiSpacer size="m" />
              <ChartPanel title="Disk used %">
                <Chart size={{ height: 220 }}>
                  <Settings showLegend legendPosition={Position.Right} />
                  <Axis id="t3" position={Position.Bottom} tickFormat={fmt} />
                  <Axis id="l3" position={Position.Left} domain={{ min: 0, max: 100 }} tickFormat={(v) => `${v}%`} />
                  <LineSeries id="disk" xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="t" yAccessors={['v']} splitSeriesAccessors={['mount']} data={diskData} />
                </Chart>
              </ChartPanel>
            </>
          ) : null}
        </>
      )}
    </>
  );
};

const ChartPanel = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <EuiPanel hasBorder hasShadow={false} paddingSize="m">
    <EuiTitle size="xs"><h3>{title}</h3></EuiTitle>
    <EuiSpacer size="s" />
    {children}
  </EuiPanel>
);
