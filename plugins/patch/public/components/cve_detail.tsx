import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import { EuiInMemoryTable, EuiButton, EuiDescriptionList, EuiFlexGroup, EuiFlexItem, EuiLink, EuiPanel, EuiSpacer, EuiText, EuiTitle, EuiButtonEmpty, EuiHealth } from '@elastic/eui';
import { VulnRow } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, fmtDate, fmtTs, daysSince, useAsync } from './common';
import { RunFlyout } from './run_flyout';

export const CvePage = ({ api, core, id }: AppDeps & { id: string }) => {
  const history = useHistory();
  const { data, error } = useAsync(() => api.cve(id), [id]);
  const { data: status } = useAsync(() => api.status(), []);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorCallout error={error} title={`Could not load ${id}`} />;
  if (!data) return <Loading />;
  const { cve, rows } = data;
  const fixableHosts = [...new Set(rows.filter((r) => r.fix_available).map((r) => r.agent_id))];
  const patch = async () => {
    setBusy(true);
    try {
      const run = await api.patch({ mode: 'agents', agents: fixableHosts, groups: [] }, { mode: 'cves', cves: [cve.id], packages: [] });
      core.notifications.toasts.addSuccess(`Patch run started on ${run.targets_total} host(s)`);
      setOpenRun(run.id);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  return (
    <>
      <EuiButtonEmpty size="xs" iconType="arrowLeft" onClick={() => history.push('/cves')}>Vulnerabilities</EuiButtonEmpty>
      <EuiFlexGroup alignItems="center" responsive={false}>
        <EuiFlexItem grow={false}><EuiTitle size="m"><h2>{cve.id}</h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><SevBadge severity={cve.severity} /></EuiFlexItem>
        {cve.score !== undefined && <EuiFlexItem grow={false}><EuiText size="s">CVSS {cve.cvss_version ?? ''} <strong>{cve.score}</strong></EuiText></EuiFlexItem>}
        {cve.overdue && <EuiFlexItem grow={false}><EuiHealth color="danger">past SLA</EuiHealth></EuiFlexItem>}
        <EuiFlexItem />
        {status?.can_write && status.forensics && <EuiFlexItem grow={false}><EuiButton fill iconType="wrench" isDisabled={!fixableHosts.length} isLoading={busy} onClick={patch}>Patch {fixableHosts.length} fixable host(s)</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem grow={2}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiText size="s">{cve.description ?? 'No description in the feed.'}</EuiText>
            <EuiSpacer size="s" />
            {cve.reference && <EuiText size="xs"><EuiLink href={cve.reference} target="_blank" external>{cve.reference}</EuiLink></EuiText>}
            <EuiText size="xs"><EuiLink href={`https://cti.wazuh.com/vulnerabilities/cves/${cve.id}`} target="_blank" external>Wazuh CTI</EuiLink> · <EuiLink href={`https://nvd.nist.gov/vuln/detail/${cve.id}`} target="_blank" external>NVD</EuiLink></EuiText>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={1}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiDescriptionList type="column" compressed listItems={[
              { title: 'Affected hosts', description: `${cve.hosts_count} (${cve.fixable_hosts} with an update available)` },
              { title: 'Packages', description: cve.packages.join(', ') },
              { title: 'First detected', description: `${fmtDate(cve.first_detected_at)} (${daysSince(cve.first_detected_at)} days ago)` },
              { title: 'SLA due', description: fmtDate(cve.sla_due_at) },
              { title: 'Published', description: fmtDate(cve.published_at) },
              { title: 'Under evaluation', description: cve.under_evaluation ? 'yes — severity may still change' : 'no' },
            ]} />
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiTitle size="xs"><h3>Where it is</h3></EuiTitle>
      <EuiSpacer size="s" />
      <EuiInMemoryTable<VulnRow> items={rows} tableLayout="auto" pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 250] }} search={{ box: { incremental: true, placeholder: 'Host or package…' } }} columns={[
        { field: 'agent_name', name: 'Host', render: (n: string, r: VulnRow) => <EuiLink onClick={() => history.push(`/hosts/${encodeURIComponent(r.agent_id)}`)}>{n}</EuiLink> },
        { field: 'package', name: 'Package' },
        { field: 'version', name: 'Installed', render: (v?: string) => v ?? '—' },
        { field: 'condition', name: 'Vulnerable when', truncateText: true, render: (v?: string) => v ?? '—' },
        { field: 'fix_available', name: 'Fix', width: '200px', render: (f: boolean, r: VulnRow) => (f ? <EuiText size="s" color="success">update to {r.candidate ?? 'newer version'}</EuiText> : <EuiText size="s" color="subdued">no update pending</EuiText>) },
        { field: 'detected_at', name: 'Detected', width: '170px', render: (d: string) => fmtTs(d) },
      ]} />
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};
