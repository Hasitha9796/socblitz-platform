import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiPanel, EuiTitle, EuiSwitch, EuiFieldNumber, EuiButton, EuiButtonEmpty,
  EuiText, EuiInMemoryTable, EuiHealth, EuiBadge, EuiStat, EuiCallOut, EuiFormRow, EuiToolTip, EuiTabs, EuiTab, EuiLink,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, humanSize, humanDuration, PctBadge, ago, fmtTime, Unavailable, pctColor } from './common';
import type { FleetStatsRow, MonitorSettings, MonitorEvent } from '../../common';

/** Fleet resource dashboard + threshold settings + breach event log. */
export const MonitoringFleet = ({ remote, core }: AppDeps) => {
  const history = useHistory();
  const status = useAsync(() => remote.status().catch(() => undefined), []);
  const [tab, setTab] = useState<'fleet' | 'events' | 'settings'>('fleet');

  if (status.data && !status.data.available) return <Unavailable reason={status.data.reason} title="Monitoring needs the forensics client" />;

  return (
    <>
      <EuiTabs size="s">
        <EuiTab isSelected={tab === 'fleet'} onClick={() => setTab('fleet')}>Fleet</EuiTab>
        <EuiTab isSelected={tab === 'events'} onClick={() => setTab('events')}>Events</EuiTab>
        <EuiTab isSelected={tab === 'settings'} onClick={() => setTab('settings')}>Settings</EuiTab>
      </EuiTabs>
      <EuiSpacer size="m" />
      {tab === 'fleet' ? <Fleet remote={remote} history={history} /> : tab === 'events' ? <Events remote={remote} /> : <SettingsTab remote={remote} core={core} scheduler={status.data?.scheduler ?? true} managerApi={status.data?.manager_api ?? false} managerErr={status.data?.manager_api_error} />}
    </>
  );
};

const Fleet = ({ remote, history }: { remote: AppDeps['remote']; history: any }) => {
  const settingsQ = useAsync(() => remote.monitorSettings(), []);
  const { data, error, loading, reload } = useAsync(() => remote.monitorFleet(), [], { intervalMs: 30000 });
  const s = settingsQ.data;
  const rows = data ?? [];
  const monitored = rows.filter((r) => !r.stale);
  const worst = (r: FleetStatsRow) => (r.sample ? Math.max(r.sample.cpu_percent, r.sample.mem_used_percent, ...r.sample.disks.map((d) => d.used_percent)) : -1);

  if (s && !s.enabled) {
    return (
      <EuiCallOut title="Fleet monitoring is off" iconType="clock" color="primary">
        <p>Turn it on under <strong>Settings</strong> to have every endpoint report CPU, memory and disk on an interval. Thresholds then raise Wazuh alerts.</p>
      </EuiCallOut>
    );
  }

  const columns = [
    { name: 'Host', render: (r: FleetStatsRow) => (r.agent_id ? <EuiLink onClick={() => history.push(`/agents/${r.agent_id}/monitoring`)}>{r.hostname}</EuiLink> : <span>{r.hostname}</span>), sortable: (r: FleetStatsRow) => r.hostname },
    { name: 'Status', width: '100px', render: (r: FleetStatsRow) => <EuiHealth color={r.stale ? 'subdued' : r.client.online ? 'success' : 'warning'}>{r.stale ? 'no data' : r.client.online ? 'online' : 'offline'}</EuiHealth> },
    { name: 'CPU', width: '90px', render: (r: FleetStatsRow) => <PctBadge pct={r.sample?.cpu_percent} threshold={s?.cpu_percent} />, sortable: (r: FleetStatsRow) => r.sample?.cpu_percent ?? -1 },
    { name: 'Memory', width: '150px', render: (r: FleetStatsRow) => r.sample ? <EuiToolTip content={`${humanSize(r.sample.mem_used)} / ${humanSize(r.sample.mem_total)}`}><span><PctBadge pct={r.sample.mem_used_percent} threshold={s?.mem_percent} /></span></EuiToolTip> : <PctBadge />, sortable: (r: FleetStatsRow) => r.sample?.mem_used_percent ?? -1 },
    { name: 'Disks', render: (r: FleetStatsRow) => r.sample ? <EuiFlexGroup gutterSize="xs" responsive={false} wrap>{r.sample.disks.map((d) => <EuiFlexItem grow={false} key={d.mount}><EuiToolTip content={`${d.mount}: ${humanSize(d.used)} / ${humanSize(d.total)}`}><EuiBadge color={pctColor(d.used_percent, s?.disk_percent)}>{d.mount} {Math.round(d.used_percent)}%</EuiBadge></EuiToolTip></EuiFlexItem>)}</EuiFlexGroup> : <EuiText size="xs" color="subdued">—</EuiText> },
    { name: 'Uptime', width: '100px', render: (r: FleetStatsRow) => (r.sample ? humanDuration(r.sample.uptime) : '—') },
    { name: 'Sampled', width: '110px', render: (r: FleetStatsRow) => (r.sample ? ago(r.sample.timestamp * 1000) : '—') },
  ];

  return (
    <>
      <EuiFlexGroup gutterSize="m" wrap>
        <StatCard title="Monitored" value={monitored.length} />
        <StatCard title="No data" value={rows.filter((r) => r.stale).length} color={rows.some((r) => r.stale) ? 'warning' : undefined} />
        <StatCard title="CPU ≥ threshold" value={monitored.filter((r) => r.sample && r.sample.cpu_percent >= (s?.cpu_percent ?? 90)).length} color="danger" />
        <StatCard title="Memory ≥ threshold" value={monitored.filter((r) => r.sample && r.sample.mem_used_percent >= (s?.mem_percent ?? 90)).length} color="danger" />
        <StatCard title="Disk ≥ threshold" value={monitored.filter((r) => r.sample?.disks.some((d) => d.used_percent >= (s?.disk_percent ?? 90))).length} color="danger" />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem><EuiText size="xs" color="subdued">Sampling every {s?.frequency_seconds ?? '—'}s.</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiInMemoryTable items={rows} loading={loading && !data} columns={columns as any}
        search={{ box: { incremental: true, placeholder: 'Filter hosts…' } }}
        sorting={{ sort: { field: 'Host', direction: 'asc' } as any }}
        pagination={{ initialPageSize: 50 }} message={loading ? 'Loading…' : 'No clients.'} />
    </>
  );
};

const StatCard = ({ title, value, color }: { title: string; value: React.ReactNode; color?: string }) => (
  <EuiFlexItem><EuiPanel paddingSize="m" hasBorder hasShadow={false}><EuiStat title={value} description={title} titleColor={color as any} titleSize="m" /></EuiPanel></EuiFlexItem>
);

const Events = ({ remote }: { remote: AppDeps['remote'] }) => {
  const { data, error, loading, reload } = useAsync(() => remote.monitorEvents(300), [], { intervalMs: 15000 });
  const columns = [
    { field: 'timestamp', name: 'Time', width: '180px', render: (t: string) => fmtTime(t) },
    { field: 'hostname', name: 'Host', sortable: true },
    { field: 'metric', name: 'Metric', width: '90px', render: (m: string, e: MonitorEvent) => <EuiBadge color="hollow">{m}{e.mount ? ` ${e.mount}` : ''}</EuiBadge> },
    { field: 'state', name: 'State', width: '110px', render: (st: string) => <EuiHealth color={st === 'breach' ? 'danger' : 'success'}>{st}</EuiHealth> },
    { name: 'Value', width: '150px', render: (e: MonitorEvent) => <EuiText size="s">{Math.round(e.value)}% (≥ {e.threshold}%)</EuiText> },
    { field: 'forwarded', name: 'To Wazuh', width: '110px', render: (f: boolean, e: MonitorEvent) => f ? <EuiHealth color="success">sent</EuiHealth> : e.forward_error ? <EuiToolTip content={e.forward_error}><EuiHealth color="danger">failed</EuiHealth></EuiToolTip> : <EuiText size="xs" color="subdued">—</EuiText> },
  ];
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem><EuiText size="s" color="subdued">Threshold breaches and recoveries. When forwarding is on, each one is also a Wazuh alert (rule 100900–100905).</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiInMemoryTable items={data ?? []} loading={loading && !data} columns={columns}
        pagination={{ initialPageSize: 50 }} sorting={{ sort: { field: 'timestamp', direction: 'desc' } }} message={loading ? 'Loading…' : 'No events yet.'} />
    </>
  );
};

const SettingsTab = ({ remote, core, scheduler, managerApi, managerErr }: { remote: AppDeps['remote']; core: AppDeps['core']; scheduler: boolean; managerApi: boolean; managerErr?: string }) => {
  const { data, loading, reload } = useAsync(() => remote.monitorSettings(), []);
  const [s, setS] = useState<MonitorSettings | null>(null);
  const cur = s ?? data ?? null;
  const [busy, setBusy] = useState(false);
  React.useEffect(() => { if (data && !s) setS(data); }, [data]);

  if (loading && !data) return <Loading />;
  if (!cur) return null;

  const save = async () => {
    setBusy(true);
    try {
      const saved = await remote.saveMonitorSettings(cur);
      setS(saved);
      core.notifications.toasts.addSuccess('Monitoring settings saved');
      reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <EuiPanel hasBorder hasShadow={false} paddingSize="l" style={{ maxWidth: 640 }}>
      {!scheduler ? <><EuiCallOut size="s" color="warning" title="Scheduler is off on this node"><p>Settings still save, but this dashboard node won't evaluate thresholds (socblitz_agents.scheduler: false).</p></EuiCallOut><EuiSpacer /></> : null}
      <EuiFormRow>
        <EuiSwitch label="Enable fleet resource monitoring" checked={cur.enabled} onChange={(e) => setS({ ...cur, enabled: e.target.checked })} />
      </EuiFormRow>
      <EuiText size="xs" color="subdued">Registers SocBlitz.Monitor.Stats as a client-event artifact on every endpoint, so each one samples CPU, memory and disk on the interval below and streams it back.</EuiText>
      <EuiSpacer />
      <EuiFormRow label="Sample interval (seconds)" helpText="How often each endpoint reports. 60–300 is plenty for capacity monitoring.">
        <EuiFieldNumber value={cur.frequency_seconds} min={15} max={3600} onChange={(e) => setS({ ...cur, frequency_seconds: Number(e.target.value) })} />
      </EuiFormRow>
      <EuiSpacer />
      <EuiTitle size="xs"><h4>Alert thresholds (%)</h4></EuiTitle>
      <EuiSpacer size="s" />
      <EuiFlexGroup>
        <EuiFlexItem><EuiFormRow label="CPU"><EuiFieldNumber value={cur.cpu_percent} min={1} max={100} onChange={(e) => setS({ ...cur, cpu_percent: Number(e.target.value) })} /></EuiFormRow></EuiFlexItem>
        <EuiFlexItem><EuiFormRow label="Memory"><EuiFieldNumber value={cur.mem_percent} min={1} max={100} onChange={(e) => setS({ ...cur, mem_percent: Number(e.target.value) })} /></EuiFormRow></EuiFlexItem>
        <EuiFlexItem><EuiFormRow label="Disk"><EuiFieldNumber value={cur.disk_percent} min={1} max={100} onChange={(e) => setS({ ...cur, disk_percent: Number(e.target.value) })} /></EuiFormRow></EuiFlexItem>
      </EuiFlexGroup>
      <EuiFormRow label="Sustained samples" helpText="Consecutive samples over the threshold before it counts as a breach (smooths spikes).">
        <EuiFieldNumber value={cur.sustained_samples} min={1} max={60} onChange={(e) => setS({ ...cur, sustained_samples: Number(e.target.value) })} style={{ width: 120 }} />
      </EuiFormRow>
      <EuiSpacer />
      <EuiFormRow>
        <EuiSwitch label="Forward breaches to the Wazuh manager as alerts" checked={cur.alert_to_wazuh} onChange={(e) => setS({ ...cur, alert_to_wazuh: e.target.checked })} disabled={!managerApi} />
      </EuiFormRow>
      {!managerApi ? <EuiText size="xs" color="danger">Manager API not reachable server-side{managerErr ? `: ${managerErr}` : ''}. Forwarding is disabled until it is.</EuiText>
        : <EuiText size="xs" color="subdued">Breaches are sent via the manager's events API and matched by the rules in tuning/socblitz-monitor-rules.xml.</EuiText>}
      <EuiSpacer />
      <EuiButton fill onClick={save} isLoading={busy}>Save settings</EuiButton>
    </EuiPanel>
  );
};
