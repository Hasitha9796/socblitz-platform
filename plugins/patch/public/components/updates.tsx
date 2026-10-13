import React, { useEffect, useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiBasicTable, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiLink, EuiSpacer, EuiText, EuiFilterGroup, EuiFilterButton, EuiButton, EuiBadge, EuiTabbedContent, EuiToolTip } from '@elastic/eui';
import { PatchUpdate } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, OsIcon, daysSince, fmtBytes, useAsync, RebootSelect } from './common';
import { RunFlyout } from './run_flyout';
import type { RebootPolicy } from '../../common';

/**
 * Every update pending anywhere in the fleet, two ways: per host row (select
 * and install), and rolled up per package (how many hosts need it).
 */
export const UpdatesPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const qs = new URLSearchParams(useLocation().search);
  const [security, setSecurity] = useState<boolean | undefined>(qs.get('security') === 'true' ? true : undefined);
  const [excluded, setExcluded] = useState<boolean | undefined>();
  const [os, setOs] = useState<string | undefined>();
  const [q, setQ] = useState('');
  const [page, setPage] = useState(0);
  const [size, setSize] = useState(50);
  const [selected, setSelected] = useState<PatchUpdate[]>([]);
  const [reboot, setReboot] = useState<RebootPolicy>('if_required');
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { data, error, loading, reload } = useAsync(() => api.updates({ security, excluded, os, q: q || undefined, page, size }), [security, excluded, os, q, page, size]);
  const { data: status } = useAsync(() => api.status(), []);
  useEffect(() => { setPage(0); }, [security, excluded, os, q]);

  const install = async (rows: PatchUpdate[]) => {
    setBusy(true);
    try {
      // one run; each host only gets the chosen packages it actually has pending
      const run = await api.patch({ mode: 'agents', agents: [...new Set(rows.map((u) => u.agent_id))], groups: [] }, { mode: 'packages', packages: [...new Set(rows.map((u) => u.name))], cves: [] }, reboot);
      core.notifications.toasts.addSuccess(`Patch run started on ${run.targets_total} host(s)`);
      setOpenRun(run.id); setSelected([]);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  const installPackage = async (name: string) => {
    setBusy(true);
    try {
      const all = await api.updates({ q: name, size: 500 });
      const rows = all.items.filter((u) => u.name === name && !u.excluded);
      if (!rows.length) throw new Error('no host has that update pending (or all are excluded)');
      await install(rows);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); setBusy(false); }
  };
  const toggleExclude = async (u: PatchUpdate) => {
    try { await api.exclude(u.id, !u.excluded, u.excluded ? '' : 'excluded from the updates page'); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const canAct = Boolean(status?.can_write && status.forensics);

  const perHost = (
    <>
      <EuiSpacer size="s" />
      {!data && loading ? <Loading /> : data && (
        <EuiBasicTable
          items={data.items} itemId="id" loading={loading} isSelectable={canAct}
          selection={canAct ? { onSelectionChange: setSelected, selectable: (u: PatchUpdate) => !u.excluded } : undefined}
          pagination={{ pageIndex: page, pageSize: size, totalItemCount: data.total, pageSizeOptions: [25, 50, 100, 200] }}
          onChange={({ page: p }: any) => { if (p) { setPage(p.index); setSize(p.size); } }}
          tableLayout="auto"
          columns={[
            { field: 'agent_name', name: 'Host', render: (n: string, u: PatchUpdate) => <span><OsIcon os={u.os} /> <EuiLink onClick={() => history.push(`/hosts/${encodeURIComponent(u.agent_id)}`)}>{n}</EuiLink></span> },
            { field: 'name', name: 'Update', render: (n: string, u: PatchUpdate) => <span>{u.title ?? n}{u.kb ? <> <EuiBadge color="hollow">{u.kb}</EuiBadge></> : null}{u.excluded ? <> <EuiToolTip content={`${u.excluded_by}: ${u.excluded_note ?? ''}`}><EuiBadge color="hollow" iconType="lock">excluded</EuiBadge></EuiToolTip></> : null}</span> },
            { field: 'security', name: 'Type', width: '100px', render: (s: boolean, u: PatchUpdate) => (s ? <EuiBadge color="danger">security</EuiBadge> : <EuiBadge color="hollow">{u.categories?.[0] ?? 'update'}</EuiBadge>) },
            { field: 'current', name: 'Installed → available', render: (c: string | undefined, u: PatchUpdate) => (u.os === 'windows' ? fmtBytes(u.size) : `${c ?? 'new'} → ${u.candidate ?? '?'}`) },
            { field: 'cves', name: 'Fixes', width: '130px', render: (c: string[], u: PatchUpdate) => (c.length ? <span>{u.max_severity && <SevBadge severity={u.max_severity} />} {c.length} CVE(s)</span> : <EuiText size="xs" color="subdued">—</EuiText>) },
            { field: 'first_seen', name: 'Pending', width: '80px', render: (v: string) => `${daysSince(v)}d` },
            ...(canAct ? [{ name: '', width: '60px', actions: [{ name: 'Exclude', description: 'Exclude from / include in patch runs', icon: 'lock' as const, type: 'icon' as const, onClick: toggleExclude }] }] : []),
          ]}
        />
      )}
    </>
  );
  const perPackage = (
    <>
      <EuiSpacer size="s" />
      {data && (
        <EuiBasicTable items={data.packages} tableLayout="auto" columns={[
          { field: 'name', name: 'Package / update', render: (n: string, p: any) => <span>{p.title ?? n}{p.title ? <><br /><EuiText size="xs" color="subdued">{n}</EuiText></> : null}</span> },
          { field: 'security', name: 'Type', width: '100px', render: (s: boolean) => (s ? <EuiBadge color="danger">security</EuiBadge> : <EuiBadge color="hollow">update</EuiBadge>) },
          { field: 'hosts', name: 'Hosts needing it', width: '130px', align: 'right' as const },
          { field: 'cves', name: 'CVEs fixed', width: '100px', align: 'right' as const },
          ...(canAct ? [{ name: '', width: '160px', render: (p: any) => <EuiButton size="s" iconType="wrench" isLoading={busy} onClick={() => installPackage(p.name)}>Install everywhere</EuiButton> }] : []),
        ]} />
      )}
    </>
  );

  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem grow={2}><EuiFieldSearch fullWidth placeholder="Package, title, KB, CVE or host" value={q} onChange={(e) => setQ(e.target.value)} isClearable /></EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFilterGroup>
            <EuiFilterButton hasActiveFilters={security === true} onClick={() => setSecurity(security ? undefined : true)}>Security</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={os === 'linux'} onClick={() => setOs(os === 'linux' ? undefined : 'linux')}>Linux</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={os === 'windows'} onClick={() => setOs(os === 'windows' ? undefined : 'windows')}>Windows</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={os === 'darwin'} onClick={() => setOs(os === 'darwin' ? undefined : 'darwin')}>macOS</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={excluded === true} onClick={() => setExcluded(excluded ? undefined : true)}>Excluded</EuiFilterButton>
          </EuiFilterGroup>
        </EuiFlexItem>
        {canAct && (
          <>
            <EuiFlexItem grow={false}><RebootSelect value={reboot} onChange={setReboot} /></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="wrench" isDisabled={!selected.length} isLoading={busy} onClick={() => install(selected)}>Install selected ({selected.length})</EuiButton></EuiFlexItem>
          </>
        )}
      </EuiFlexGroup>
      <ErrorCallout error={error} />
      {data && <><EuiSpacer size="xs" /><EuiText size="xs" color="subdued">{data.total} pending update row(s) across the fleet</EuiText></>}
      <EuiTabbedContent tabs={[{ id: 'hosts', name: 'By host', content: perHost }, { id: 'packages', name: 'By package', content: perPackage }]} />
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};
