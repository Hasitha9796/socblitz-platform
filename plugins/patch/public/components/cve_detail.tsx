import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import { EuiInMemoryTable, EuiBasicTable, EuiButton, EuiDescriptionList, EuiFlexGroup, EuiFlexItem, EuiLink, EuiPanel, EuiSpacer, EuiText, EuiTitle, EuiButtonEmpty, EuiHealth, EuiBadge, EuiCallOut } from '@elastic/eui';
import { EXCEPTION_LABEL, FindingException, VulnRow, exceptionActive } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, PriorityBadge, KevBadge, fmtEpss, fmtDate, fmtTs, daysSince, useAsync } from './common';
import { RunFlyout } from './run_flyout';
import { ExceptionFlyout } from './exception_flyout';

/** What fixes a finding, in plain words (shared with the host page). */
export const FixCell = ({ r }: { r: VulnRow }) => {
  if (r.inactive_kernel) return <EuiText size="xs" color="subdued">kernel not running — not counted (remove with autoremove)</EuiText>;
  if (r.exception) return <EuiBadge color="hollow">{EXCEPTION_LABEL[r.exception]}</EuiBadge>;
  if (r.fix_available) return <EuiText size="s" color="success">update to {r.candidate ?? 'newer version'}</EuiText>;
  if (r.fixed_by_reboot) return <EuiText size="s" color="warning">reboot — fixed kernel installed</EuiText>;
  if (r.fixed_version && r.fix_esm) return <EuiText size="s" color="warning">fix {r.fixed_version} needs Ubuntu Pro (ESM)</EuiText>;
  if (r.fixed_version) return <EuiText size="s" color="warning">fix {r.fixed_version} published, not offered by this host's repos</EuiText>;
  return <EuiText size="xs" color="subdued">no fix published yet</EuiText>;
};

export const CvePage = ({ api, core, id }: AppDeps & { id: string }) => {
  const history = useHistory();
  const { data, error, reload } = useAsync(() => api.cve(id), [id]);
  const { data: status } = useAsync(() => api.status(), []);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [exc, setExc] = useState<{ id: string; name: string } | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorCallout error={error} title={`Could not load ${id}`} />;
  if (!data) return <Loading />;
  const { cve, rows, intel, exceptions } = data;
  const counted = rows.filter((r) => !r.inactive_kernel);
  const fixableHosts = [...new Set(counted.filter((r) => r.fix_available && !r.exception).map((r) => r.agent_id))];
  const rebootHosts = [...new Set(counted.filter((r) => r.fixed_by_reboot).map((r) => r.agent_id))];
  const canWrite = Boolean(status?.can_write);
  const patch = async () => {
    setBusy(true);
    try {
      const run = await api.patch({ mode: 'agents', agents: fixableHosts, groups: [] }, { mode: 'cves', cves: [cve.id], packages: [] });
      core.notifications.toasts.addSuccess(`Patch run started on ${run.targets_total} host(s)`);
      setOpenRun(run.id);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  const rebootNow = async () => {
    if (!window.confirm(`Reboot ${rebootHosts.length} host(s) into their installed fixed kernel (60 s delay)?`)) return;
    try { const run = await api.reboot({ mode: 'agents', agents: rebootHosts, groups: [] }); setOpenRun(run.id); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const revoke = async (e: FindingException) => {
    if (!window.confirm('Revoke this exception?')) return;
    try { await api.removeException(e.id); setTimeout(reload, 3000); } catch (err: any) { core.notifications.toasts.addDanger(err.message); }
  };
  return (
    <>
      <EuiButtonEmpty size="xs" iconType="arrowLeft" onClick={() => history.push('/cves')}>Vulnerabilities</EuiButtonEmpty>
      <EuiFlexGroup alignItems="center" responsive={false} wrap gutterSize="s">
        <EuiFlexItem grow={false}><EuiTitle size="m"><h2>{cve.id}</h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><PriorityBadge priority={cve.priority} /></EuiFlexItem>
        {cve.kev && <EuiFlexItem grow={false}><KevBadge ransomware={cve.kev_ransomware} due={cve.kev_due} /></EuiFlexItem>}
        <EuiFlexItem grow={false}><SevBadge severity={cve.severity} /></EuiFlexItem>
        {cve.score !== undefined && <EuiFlexItem grow={false}><EuiText size="s">CVSS {cve.cvss_version ?? ''} <strong>{cve.score}</strong></EuiText></EuiFlexItem>}
        {cve.overdue && <EuiFlexItem grow={false}><EuiHealth color="danger">past SLA</EuiHealth></EuiFlexItem>}
        <EuiFlexItem />
        {canWrite && <EuiFlexItem grow={false}><EuiButton size="s" iconType="checkInCircleFilled" onClick={() => setExc(null)}>Exception…</EuiButton></EuiFlexItem>}
        {canWrite && status?.forensics && rebootHosts.length > 0 && <EuiFlexItem grow={false}><EuiButton size="s" color="warning" iconType="refresh" onClick={rebootNow}>Reboot {rebootHosts.length} host(s)</EuiButton></EuiFlexItem>}
        {canWrite && status?.forensics && <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="wrench" isDisabled={!fixableHosts.length} isLoading={busy} onClick={patch}>Patch {fixableHosts.length} host(s)</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {cve.kev && (
        <>
          <EuiCallOut color="danger" iconType="alert" title={`Actively exploited — in the CISA KEV catalog since ${fmtDate(cve.kev_added)}${cve.kev_ransomware ? ', known ransomware use' : ''}`}>
            {intel?.kev_name && <p><strong>{intel.kev_name}</strong>{intel.kev_vendor ? ` (${intel.kev_vendor} ${intel.kev_product ?? ''})` : ''}</p>}
            {cve.kev_action && <p>Required action: {cve.kev_action}</p>}
            {cve.kev_due && <p>CISA remediation due date: {fmtDate(cve.kev_due)}</p>}
          </EuiCallOut>
          <EuiSpacer size="m" />
        </>
      )}
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem grow={2}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiText size="s">{cve.description ?? 'No description in the feed.'}</EuiText>
            <EuiSpacer size="s" />
            {cve.reference && <EuiText size="xs"><EuiLink href={cve.reference} target="_blank" external>{cve.reference}</EuiLink></EuiText>}
            <EuiText size="xs">
              <EuiLink href={`https://cti.wazuh.com/vulnerabilities/cves/${cve.id}`} target="_blank" external>Wazuh CTI</EuiLink> · <EuiLink href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" external>NVD</EuiLink>
              {' · '}<EuiLink href={`https://ubuntu.com/security/${cve.id}`} target="_blank" external>Ubuntu</EuiLink> · <EuiLink href={`https://msrc.microsoft.com/update-guide/vulnerability/${cve.id}`} target="_blank" external>MSRC</EuiLink>
              {' · '}<EuiLink href={`https://www.first.org/epss/data_stats?cve=${cve.id}`} target="_blank" external>EPSS</EuiLink>
            </EuiText>
          </EuiPanel>
          <EuiSpacer size="m" />
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiFlexGroup alignItems="center" responsive={false}>
              <EuiFlexItem grow={false}><EuiTitle size="xs"><h3>Risk {cve.risk}/100</h3></EuiTitle></EuiFlexItem>
              <EuiFlexItem><EuiText size="xs" color="subdued">CVSS impact + real-world exploitation (CISA KEV, FIRST EPSS) + the most critical affected asset</EuiText></EuiFlexItem>
            </EuiFlexGroup>
            <EuiSpacer size="s" />
            <EuiText size="s"><ul>{(cve.risk_factors ?? []).map((f, i) => <li key={i}>{f}</li>)}</ul></EuiText>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={1}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiDescriptionList type="column" compressed listItems={[
              { title: 'Affected hosts', description: `${cve.hosts_count} (${cve.fixable_hosts} with an update, ${cve.reboot_fix_hosts} fixed by reboot${cve.excepted_hosts ? `, ${cve.excepted_hosts} excepted` : ''})` },
              { title: 'EPSS', description: typeof cve.epss === 'number' ? `${fmtEpss(cve.epss)} chance of exploitation in 30 days (percentile ${Math.round((cve.epss_pct ?? 0) * 100)})` : 'no score' },
              { title: 'Packages', description: cve.packages.join(', ') },
              { title: 'Most critical asset', description: cve.max_criticality ?? 3 },
              { title: 'First detected', description: `${fmtDate(cve.first_detected_at)} (${daysSince(cve.first_detected_at)} days ago)` },
              { title: 'SLA due', description: `${fmtDate(cve.sla_due_at)}${cve.kev ? ' (KEV SLA)' : ''}` },
              { title: 'Published', description: fmtDate(cve.published_at) },
              { title: 'Under evaluation', description: cve.under_evaluation ? 'yes — severity may still change' : 'no' },
            ]} />
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      {exceptions.length > 0 && (
        <>
          <EuiSpacer size="m" />
          <EuiTitle size="xs"><h3>Exceptions</h3></EuiTitle>
          <EuiSpacer size="s" />
          <EuiBasicTable<FindingException> items={exceptions} tableLayout="auto" columns={[
            { field: 'type', name: 'Decision', render: (t: FindingException['type']) => EXCEPTION_LABEL[t] },
            { field: 'agent_name', name: 'Scope', render: (n: string | undefined, e: FindingException) => (e.agent_id ? n ?? e.agent_id : 'all hosts') },
            { field: 'reason', name: 'Justification' },
            { field: 'created_by', name: 'By', render: (b: string, e: FindingException) => `${b}, ${fmtDate(e.created_at)}` },
            { field: 'expires_at', name: 'Expires', render: (d: string | undefined, e: FindingException) => (!d ? 'never' : exceptionActive(e) ? fmtDate(d) : <EuiHealth color="danger">expired {fmtDate(d)}</EuiHealth>) },
            ...(canWrite ? [{ name: '', width: '50px', actions: [{ name: 'Revoke', description: 'Revoke', icon: 'trash' as const, type: 'icon' as const, color: 'danger' as const, onClick: revoke }] }] : []),
          ]} />
        </>
      )}
      <EuiSpacer size="m" />
      <EuiTitle size="xs"><h3>Where it is</h3></EuiTitle>
      <EuiSpacer size="s" />
      <EuiInMemoryTable<VulnRow> items={rows} tableLayout="auto" pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 250] }} search={{ box: { incremental: true, placeholder: 'Host or package…' } }} columns={[
        { field: 'agent_name', name: 'Host', render: (n: string, r: VulnRow) => <EuiLink onClick={() => history.push(`/hosts/${encodeURIComponent(r.agent_id)}`)}>{n}</EuiLink> },
        { field: 'package', name: 'Package', render: (p: string, r: VulnRow) => <span style={{ opacity: r.inactive_kernel ? 0.55 : 1 }}>{p}</span> },
        { field: 'version', name: 'Installed', render: (v?: string) => v ?? '—' },
        { field: 'condition', name: 'Vulnerable when', truncateText: true, render: (v?: string) => v ?? '—' },
        { field: 'fix_available', name: 'Fix', width: '260px', render: (_: boolean, r: VulnRow) => <FixCell r={r} /> },
        { field: 'detected_at', name: 'Detected', width: '170px', render: (d: string) => fmtTs(d) },
        ...(canWrite ? [{ name: '', width: '50px', actions: [{ name: 'Exception', description: 'Exception for this host', icon: 'checkInCircleFilled' as const, type: 'icon' as const, onClick: (r: VulnRow) => setExc({ id: r.agent_id, name: r.agent_name }) }] }] : []),
      ]} />
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
      {exc !== undefined && <ExceptionFlyout api={api} core={core} cves={[cve.id]} agent={exc ?? undefined} onClose={() => setExc(undefined)} onSaved={() => setTimeout(reload, 4000)} />}
    </>
  );
};
