import React, { useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiBasicTable, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiLink, EuiSpacer, EuiText, EuiFilterGroup, EuiFilterButton, EuiHealth, EuiButton, EuiToolTip } from '@elastic/eui';
import { Compliance, PatchHost } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, ScoreBar, OsIcon, ComplianceBadge, ago, useAsync } from './common';
import { RunFlyout } from './run_flyout';

export const HostsPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const qs = new URLSearchParams(useLocation().search);
  const [compliance, setCompliance] = useState<Compliance | undefined>((qs.get('compliance') as Compliance) ?? undefined);
  const [reboot, setReboot] = useState(qs.get('reboot') === 'true');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<PatchHost[]>([]);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const { data, error, loading, reload } = useAsync(() => api.hosts(), [], { intervalMs: 20000 });
  const { data: status } = useAsync(() => api.status(), []);
  const items = (data ?? []).filter((h) => (!compliance || h.compliance === compliance) && (!reboot || h.reboot_required) && (!q || `${h.agent_name} ${h.os_name ?? ''} ${h.groups.join(' ')} ${h.ip ?? ''}`.toLowerCase().includes(q.toLowerCase())));
  const act = async (what: string, fn: () => Promise<{ id: string; targets_total: number }>, label: string) => {
    setBusy(what);
    try { const run = await fn(); core.notifications.toasts.addSuccess(`${label} started on ${run.targets_total} host(s)`); setOpenRun(run.id); setSelected([]); setTimeout(reload, 3000); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(null); }
  };
  const targets = { mode: 'agents' as const, agents: selected.map((h) => h.id), groups: [] };
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem grow={2}><EuiFieldSearch fullWidth placeholder="Host, OS, group or IP" value={q} onChange={(e) => setQ(e.target.value)} isClearable /></EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFilterGroup>
            {(['compliant', 'at_risk', 'non_compliant', 'unknown'] as Compliance[]).map((c) => (
              <EuiFilterButton key={c} hasActiveFilters={compliance === c} onClick={() => setCompliance(compliance === c ? undefined : c)}>{c.replace('_', ' ')}</EuiFilterButton>
            ))}
            <EuiFilterButton hasActiveFilters={reboot} onClick={() => setReboot(!reboot)}>reboot pending</EuiFilterButton>
          </EuiFilterGroup>
        </EuiFlexItem>
        {status?.can_write && status.forensics && (
          <>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="search" isDisabled={!selected.length} isLoading={busy === 'scan'} onClick={() => act('scan', () => api.scan(targets), 'Scan')}>Scan</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="wrench" isDisabled={!selected.length} isLoading={busy === 'patch'} onClick={() => act('patch', () => api.patch(targets, { mode: 'security', packages: [], cves: [] }), 'Security patch run')}>Install security updates</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" color="warning" iconType="refresh" isDisabled={!selected.length || !selected.some((h) => h.reboot_required)} isLoading={busy === 'reboot'} onClick={() => { if (window.confirm(`Reboot ${selected.filter((h) => h.reboot_required).length} host(s) that need it?`)) act('reboot', () => api.reboot({ ...targets, agents: selected.filter((h) => h.reboot_required).map((h) => h.id) }), 'Reboot'); }}>Reboot pending</EuiButton></EuiFlexItem>
          </>
        )}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      {!data && loading ? <Loading /> : (
        <EuiBasicTable
          items={items}
          itemId="id"
          isSelectable
          selection={{ onSelectionChange: setSelected, selectable: (h: PatchHost) => Boolean(h.client_id) }}
          tableLayout="auto"
          columns={[
            { field: 'agent_name', name: 'Host', render: (n: string, h: PatchHost) => (
              <span><OsIcon os={h.os} name={h.os_name} /> <EuiLink onClick={() => history.push(`/hosts/${encodeURIComponent(h.id)}`)}>{n}</EuiLink> <EuiText size="xs" color="subdued" style={{ display: 'inline' }}>{h.id}</EuiText></span>) },
            { field: 'os_name', name: 'OS', truncateText: true, render: (v?: string) => v ?? '—' },
            { field: 'compliance', name: 'Compliance', width: '190px', render: (c: Compliance, h: PatchHost) => <EuiToolTip content={h.deductions.map((d) => `−${d.points} ${d.reason}`).join('\n') || 'no deductions'}><span><ScoreBar score={h.score} compliance={c} /></span></EuiToolTip> },
            { field: 'vulns', name: 'CVEs', render: (v: PatchHost['vulns'], h: PatchHost) => (h.vulns_total ? <span>{v.Critical ? <SevBadge severity="Critical" count={v.Critical} /> : null} {v.High ? <SevBadge severity="High" count={v.High} /> : null} {v.Medium ? <SevBadge severity="Medium" count={v.Medium} /> : null} {v.Low ? <SevBadge severity="Low" count={v.Low} /> : null}</span> : <EuiText size="xs" color="subdued">none</EuiText>) },
            { field: 'vulns_overdue', name: 'Past SLA', width: '80px', align: 'right' as const, render: (o: PatchHost['vulns_overdue']) => { const n = o.Critical + o.High + o.Medium + o.Low; return n ? <EuiText size="s" color="danger">{n}</EuiText> : '—'; } },
            { field: 'updates_security', name: 'Updates', width: '110px', render: (s: number, h: PatchHost) => (h.scanned_at ? <span><strong style={{ color: s ? '#bd271e' : undefined }}>{s}</strong> sec / {h.updates_total}</span> : <EuiText size="xs" color="subdued">not scanned</EuiText>) },
            { field: 'reboot_required', name: 'Reboot', width: '80px', render: (r: boolean, h: PatchHost) => (r ? <EuiToolTip content={h.reboot_reason}><EuiHealth color="warning">pending</EuiHealth></EuiToolTip> : '—') },
            { field: 'scanned_at', name: 'Scanned', width: '100px', render: (v?: string, h?: PatchHost) => <EuiToolTip content={h?.scan_error}><span style={{ color: h?.scan_error ? '#bd271e' : undefined }}>{ago(v)}</span></EuiToolTip> },
            { field: 'client_online', name: 'Agent', width: '90px', render: (on: boolean | undefined, h: PatchHost) => (!h.client_id ? <EuiHealth color="subdued">no client</EuiHealth> : on ? <EuiHealth color="success">online</EuiHealth> : <EuiHealth color="danger">offline</EuiHealth>) },
            { field: 'compliance', name: '', width: '110px', render: (c: Compliance) => <ComplianceBadge compliance={c} /> },
          ]}
        />
      )}
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};
