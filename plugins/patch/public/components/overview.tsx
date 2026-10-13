import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import { EuiBasicTable, EuiButton, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiPanel, EuiSpacer, EuiText, EuiTitle, EuiLink, EuiHealth, EuiButtonEmpty } from '@elastic/eui';
import { Chart, Settings, Axis, BarSeries, Position, ScaleType, niceTimeFormatter } from '@elastic/charts';
import { COMPLIANCE_COLOR, COMPLIANCE_LABEL, CveSummary, Overview, PatchHost, SEVERITY_COLOR } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, StatPanel, SevBadge, ScoreBar, OsIcon, ago, inFuture, useAsync, RunProgress } from './common';
import { RunFlyout, RunsTable } from './run_flyout';

const Panel = ({ title, children, action }: { title: string; children: React.ReactNode; action?: React.ReactNode }) => (
  <EuiPanel hasShadow={false} hasBorder paddingSize="m">
    <EuiFlexGroup alignItems="center" responsive={false}><EuiFlexItem><EuiTitle size="xs"><h3>{title}</h3></EuiTitle></EuiFlexItem>{action && <EuiFlexItem grow={false}>{action}</EuiFlexItem>}</EuiFlexGroup>
    <EuiSpacer size="s" />
    {children}
  </EuiPanel>
);

export const OverviewPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const { data, error, reload } = useAsync(() => api.overview(), [], { intervalMs: 30000 });
  const [busy, setBusy] = useState<string | null>(null);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const act = async (what: string, fn: () => Promise<any>, msg: string) => {
    setBusy(what);
    try { await fn(); core.notifications.toasts.addSuccess(msg); setTimeout(reload, 3000); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(null); }
  };
  if (error) return <ErrorCallout error={error} title="Could not load the overview" />;
  if (!data) return <Loading text="Loading fleet picture…" />;
  const st = data.status;
  const totalCves = Object.values(data.vulns).reduce((a, b) => a + b, 0);
  return (
    <>
      {!st.forensics && <><EuiCallOut color="warning" iconType="alert" title="SocBlitz Forensics (Velociraptor) is not available">Vulnerability data still syncs from the detector, but endpoints cannot be scanned for updates, patched or rebooted until the socblitzForensics plugin is installed and its API connection configured.</EuiCallOut><EuiSpacer size="s" /></>}
      {st.forensics && !st.artifact_ok && st.artifact_error && <><EuiCallOut color="warning" iconType="alert" title="The SocBlitz.Patch.Exec artifact is not registered on the Velociraptor server">{st.artifact_error}</EuiCallOut><EuiSpacer size="s" /></>}
      {st.last_sync_error && <><EuiCallOut color="warning" iconType="alert" title="The last vulnerability sync failed">{st.last_sync_error}</EuiCallOut><EuiSpacer size="s" /></>}
      {!st.last_sync && !st.last_sync_error && <><EuiCallOut color="primary" iconType="clock" title="First sync pending">The engine reads the vulnerability detector's index shortly after the dashboard starts{st.next_sync ? ` (in ${inFuture(st.next_sync)})` : ''}.</EuiCallOut><EuiSpacer size="s" /></>}
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
        <EuiFlexItem><EuiText size="xs" color="subdued">
          <EuiHealth color={st.syncing ? 'warning' : st.last_sync_error ? 'danger' : 'success'}>{st.syncing ? 'syncing…' : `vulnerabilities synced ${ago(st.last_sync)}`}</EuiHealth>
          {' · '}<EuiHealth color={st.scanning ? 'warning' : st.last_scan_error ? 'danger' : st.last_scan ? 'success' : 'subdued'}>{st.scanning ? 'scanning endpoints…' : `endpoints scanned ${ago(st.last_scan)}`}</EuiHealth>
          {st.next_scan && !st.scanning ? ` (next in ${inFuture(st.next_scan)})` : ''} · {data.hosts_scanned}/{data.hosts} hosts scanned · index <code>{st.vuln_pattern}</code>
        </EuiText></EuiFlexItem>
        {st.scanning && st.scan_progress && <EuiFlexItem grow={false}><RunProgress done={st.scan_progress.done} total={st.scan_progress.total} /></EuiFlexItem>}
        {st.can_write && <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="refresh" onClick={() => act('sync', api.sync, 'Sync started')} isLoading={busy === 'sync' || st.syncing}>Sync now</EuiButtonEmpty></EuiFlexItem>}
        {st.can_write && st.forensics && <EuiFlexItem grow={false}><EuiButton size="s" iconType="search" onClick={() => act('scan', () => api.scan(), 'Fleet scan started — hosts update as they answer')} isLoading={busy === 'scan' || st.scanning}>Scan fleet now</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <StatPanel title="Critical CVEs" value={data.vulns.Critical} color={SEVERITY_COLOR.Critical} onClick={() => history.push('/cves?severity=Critical')} />
        <StatPanel title="High CVEs" value={data.vulns.High} color={SEVERITY_COLOR.High} onClick={() => history.push('/cves?severity=High')} />
        <StatPanel title="Past SLA" value={data.vulns_overdue} color={data.vulns_overdue ? SEVERITY_COLOR.Critical : undefined} onClick={() => history.push('/cves?overdue=true')} sub={`of ${totalCves} CVEs`} />
        <StatPanel title="Fixable now" value={data.vulns_fixable} color={data.vulns_fixable ? '#54b399' : undefined} onClick={() => history.push('/cves?fixable=true')} sub="an update is available" />
        <StatPanel title="Security updates pending" value={data.updates_security} color={data.updates_security ? SEVERITY_COLOR.High : undefined} onClick={() => history.push('/updates?security=true')} sub={`on ${data.hosts_with_security_updates} host(s); ${data.updates_pending} updates in total`} />
        <StatPanel title="Reboot pending" value={data.hosts_reboot_pending} color={data.hosts_reboot_pending ? SEVERITY_COLOR.High : undefined} onClick={() => history.push('/hosts?reboot=true')} />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem grow={1}>
          <Panel title="Host compliance">
            <EuiFlexGroup gutterSize="s" wrap responsive={false}>
              {(['compliant', 'at_risk', 'non_compliant', 'unknown'] as const).map((c) => (
                <EuiFlexItem key={c} grow={false}>
                  <EuiPanel paddingSize="s" hasShadow={false} hasBorder onClick={() => history.push(`/hosts?compliance=${c}`)} style={{ cursor: 'pointer', borderLeft: `4px solid ${COMPLIANCE_COLOR[c]}`, minWidth: 110 }}>
                    <EuiText size="s"><strong style={{ fontSize: 20 }}>{data.compliance[c]}</strong><br />{COMPLIANCE_LABEL[c]}</EuiText>
                  </EuiPanel>
                </EuiFlexItem>
              ))}
            </EuiFlexGroup>
            <EuiSpacer size="s" />
            <EuiText size="xs" color="subdued">Score = 100 − deductions for pending security updates, CVEs past their SLA, pending reboots and stale scans. Every deduction is listed on the host page.</EuiText>
          </Panel>
        </EuiFlexItem>
        <EuiFlexItem grow={2}>
          <Panel title="New detections per day (30 days)">
            {data.trend.length === 0 ? <EuiText size="s" color="subdued">No detections in the window.</EuiText> : (
              <Chart size={{ height: 180 }}>
                <Settings showLegend legendPosition={Position.Right} />
                <Axis id="x" position={Position.Bottom} tickFormat={niceTimeFormatter([Date.parse(data.trend[0].ts), Date.parse(data.trend[data.trend.length - 1].ts)])} />
                <Axis id="y" position={Position.Left} />
                {(['Critical', 'High', 'Medium', 'Low'] as const).map((s) => (
                  <BarSeries key={s} id={s} name={s} xScaleType={ScaleType.Time} yScaleType={ScaleType.Linear} xAccessor="ts" yAccessors={[s]} stackAccessors={['ts']} color={SEVERITY_COLOR[s]}
                    data={data.trend.map((r) => ({ ...r, ts: Date.parse(r.ts) }))} />
                ))}
              </Chart>
            )}
          </Panel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem>
          <Panel title="Hosts needing attention" action={<EuiLink onClick={() => history.push('/hosts')}>All hosts</EuiLink>}>
            {data.worst_hosts.length === 0 ? <EuiText size="s" color="subdued">Nothing scored yet.</EuiText> : (
              <EuiBasicTable items={data.worst_hosts} tableLayout="auto" columns={[
                { field: 'agent_name', name: 'Host', render: (n: string, h: PatchHost) => <span><OsIcon os={h.os} name={h.os_name} /> <EuiLink onClick={() => history.push(`/hosts/${encodeURIComponent(h.id)}`)}>{n}</EuiLink></span> },
                { field: 'score', name: 'Compliance', width: '170px', render: (s: number, h: PatchHost) => <ScoreBar score={s} compliance={h.compliance} /> },
                { field: 'vulns', name: 'CVEs', render: (v: PatchHost['vulns']) => <span>{v.Critical ? <SevBadge severity="Critical" count={v.Critical} /> : null} {v.High ? <SevBadge severity="High" count={v.High} /> : null} {v.Medium ? <SevBadge severity="Medium" count={v.Medium} /> : null}</span> },
                { field: 'updates_security', name: 'Sec. updates', width: '90px', align: 'right' as const },
                { field: 'reboot_required', name: 'Reboot', width: '70px', render: (r: boolean) => (r ? <EuiHealth color="warning">yes</EuiHealth> : '—') },
              ]} />
            )}
          </Panel>
        </EuiFlexItem>
        <EuiFlexItem>
          <Panel title="Most widespread CVEs" action={<EuiLink onClick={() => history.push('/cves')}>All vulnerabilities</EuiLink>}>
            {data.top_cves.length === 0 ? <EuiText size="s" color="subdued">No vulnerabilities reported.</EuiText> : (
              <EuiBasicTable items={data.top_cves} tableLayout="auto" columns={[
                { field: 'id', name: 'CVE', render: (id: string) => <EuiLink onClick={() => history.push(`/cves/${encodeURIComponent(id)}`)}>{id}</EuiLink> },
                { field: 'severity', name: 'Severity', width: '100px', render: (s: CveSummary['severity'], c: CveSummary) => <span><SevBadge severity={s} />{c.score !== undefined ? <small> {c.score}</small> : null}</span> },
                { field: 'hosts_count', name: 'Hosts', width: '60px', align: 'right' as const },
                { field: 'fixable_hosts', name: 'Fixable', width: '70px', align: 'right' as const },
                { field: 'packages', name: 'Package', truncateText: true, render: (p: string[]) => p.slice(0, 3).join(', ') + (p.length > 3 ? ` +${p.length - 3}` : '') },
              ]} />
            )}
          </Panel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem grow={1}>
          <Panel title="Most vulnerable packages">
            {data.top_packages.length === 0 ? <EuiText size="s" color="subdued">—</EuiText> : (
              <EuiBasicTable<Overview['top_packages'][number]> items={data.top_packages} tableLayout="auto" columns={[
                { field: 'name', name: 'Package', render: (n: string) => <EuiLink onClick={() => history.push(`/cves?package=${encodeURIComponent(n)}`)}>{n}</EuiLink> },
                { field: 'max_severity', name: 'Worst', width: '90px', render: (s: CveSummary['severity']) => <SevBadge severity={s} /> },
                { field: 'cves', name: 'CVEs', width: '60px', align: 'right' as const },
                { field: 'hosts', name: 'Hosts', width: '60px', align: 'right' as const },
              ]} />
            )}
          </Panel>
        </EuiFlexItem>
        <EuiFlexItem grow={2}>
          <Panel title="Recent runs" action={<EuiLink onClick={() => history.push('/jobs/runs')}>All runs</EuiLink>}>
            <RunsTable runs={data.recent_runs} onOpen={setOpenRun} />
          </Panel>
        </EuiFlexItem>
      </EuiFlexGroup>
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};
