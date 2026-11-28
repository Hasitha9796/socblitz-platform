import React, { useEffect, useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiBasicTable, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiLink, EuiSpacer, EuiText, EuiFilterGroup, EuiFilterButton, EuiComboBox, EuiButton, EuiButtonEmpty, EuiToolTip, EuiBadge } from '@elastic/eui';
import { CveSummary, PRIORITIES, Priority, SEVERITIES, Severity } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, PriorityBadge, KevBadge, RiskValue, fmtEpss, fmtDate, daysSince, useAsync, download } from './common';
import { RunFlyout } from './run_flyout';
import { ExceptionFlyout } from './exception_flyout';

const useQuery = () => new URLSearchParams(useLocation().search);
const tri = (v: string | null) => (v === 'true' ? true : undefined);

export const VulnerabilitiesPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const qs = useQuery();
  const [severity, setSeverity] = useState<Severity[]>((qs.get('severity')?.split(',').filter(Boolean) as Severity[]) ?? []);
  const [priority, setPriority] = useState<Priority[]>((qs.get('priority')?.split(',').filter(Boolean) as Priority[]) ?? []);
  const [overdue, setOverdue] = useState<boolean | undefined>(tri(qs.get('overdue')));
  const [fixable, setFixable] = useState<boolean | undefined>(tri(qs.get('fixable')));
  const [kev, setKev] = useState<boolean | undefined>(tri(qs.get('kev')));
  const [reboot, setReboot] = useState<boolean | undefined>(tri(qs.get('reboot')));
  const [excepted, setExcepted] = useState(qs.get('status') === 'excepted');
  const [host] = useState<string | undefined>(qs.get('host') ?? undefined);
  const [pkg] = useState<string | undefined>(qs.get('package') ?? undefined);
  const [q, setQ] = useState(qs.get('q') ?? '');
  const [page, setPage] = useState(0);
  const [size, setSize] = useState(50);
  const [sort, setSort] = useState<{ field: string; direction: 'asc' | 'desc' }>({ field: 'risk', direction: 'desc' });
  const [selected, setSelected] = useState<CveSummary[]>([]);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [excFor, setExcFor] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const { data, error, loading, reload } = useAsync(
    () => api.cves({ severity: severity.join(',') || undefined, priority: priority.join(',') || undefined, overdue, fixable, kev, reboot, status: excepted ? 'excepted,partially_excepted' : undefined, host, package: pkg, q: q || undefined, page, size, sort: sort.field, dir: sort.direction }),
    [severity.join(','), priority.join(','), overdue, fixable, kev, reboot, excepted, host, pkg, q, page, size, sort.field, sort.direction]
  );
  const { data: status } = useAsync(() => api.status(), []);
  useEffect(() => { setPage(0); }, [severity, priority, overdue, fixable, kev, reboot, excepted, q]);
  const canAct = Boolean(status?.can_write);

  const patchSelected = async () => {
    setBusy(true);
    try {
      const hosts = [...new Set(selected.filter((c) => c.fixable_hosts > 0).flatMap((c) => c.hosts))];
      const run = await api.patch({ mode: 'agents', agents: hosts, groups: [] }, { mode: 'cves', cves: selected.filter((c) => c.fixable_hosts > 0).map((c) => c.id), packages: [] });
      core.notifications.toasts.addSuccess(`Patch run started on ${run.targets_total} host(s)`);
      setOpenRun(run.id);
      setSelected([]);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };

  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem grow={2} style={{ minWidth: 240 }}><EuiFieldSearch fullWidth placeholder="CVE id, package or words from the description" value={q} onChange={(e) => setQ(e.target.value)} isClearable /></EuiFlexItem>
        <EuiFlexItem grow={1} style={{ minWidth: 160 }}>
          <EuiComboBox placeholder="Priority" options={PRIORITIES.map((s) => ({ label: s }))} selectedOptions={priority.map((s) => ({ label: s }))} onChange={(sel) => setPriority(sel.map((s) => s.label as Priority))} isClearable />
        </EuiFlexItem>
        <EuiFlexItem grow={1} style={{ minWidth: 160 }}>
          <EuiComboBox placeholder="Severity" options={SEVERITIES.map((s) => ({ label: s }))} selectedOptions={severity.map((s) => ({ label: s }))} onChange={(sel) => setSeverity(sel.map((s) => s.label as Severity))} isClearable />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFilterGroup>
            <EuiFilterButton hasActiveFilters={kev === true} onClick={() => setKev(kev ? undefined : true)}>CISA KEV</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={overdue === true} onClick={() => setOverdue(overdue ? undefined : true)}>Past SLA</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={fixable === true} onClick={() => setFixable(fixable === true ? undefined : true)}>Update available</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={reboot === true} onClick={() => setReboot(reboot ? undefined : true)}>Fixed by reboot</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={fixable === false} onClick={() => setFixable(fixable === false ? undefined : false)}>No fix yet</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={excepted} onClick={() => setExcepted(!excepted)}>Excepted</EuiFilterButton>
          </EuiFilterGroup>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap responsive={false}>
        {(host || pkg) && <EuiFlexItem grow={false}><EuiText size="s">filtered by {host ? `host ${host}` : ''}{host && pkg ? ', ' : ''}{pkg ? `package ${pkg}` : ''} — <EuiLink onClick={() => history.push('/cves')}>clear</EuiLink></EuiText></EuiFlexItem>}
        <EuiFlexItem />
        <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="exportAction" onClick={() => download(api.exportUrl())}>Export CSV</EuiButtonEmpty></EuiFlexItem>
        {canAct && <EuiFlexItem grow={false}><EuiButton size="s" iconType="checkInCircleFilled" isDisabled={!selected.length} onClick={() => setExcFor(selected.map((c) => c.id))}>Exception…</EuiButton></EuiFlexItem>}
        {canAct && status?.forensics && <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="wrench" isDisabled={!selected.some((c) => c.fixable_hosts > 0)} isLoading={busy} onClick={patchSelected}>Patch {selected.length ? `${selected.filter((c) => c.fixable_hosts > 0).length} fixable CVE(s)` : 'selected'}</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      {!data && loading ? <Loading /> : data && (
        <>
          <EuiText size="xs" color="subdued">{data.total} CVE(s), ranked by risk (CVSS + CISA KEV + EPSS + asset criticality — hover a score for the breakdown) · findings on installed-but-not-running kernels are not counted · excepted CVEs are hidden unless you ask for them</EuiText>
          <EuiSpacer size="xs" />
          <EuiBasicTable
            items={data.items}
            itemId="id"
            loading={loading}
            selection={{ selectable: () => canAct, onSelectionChange: setSelected }}
            isSelectable
            sorting={{ sort: sort as any }}
            pagination={{ pageIndex: page, pageSize: size, totalItemCount: data.total, pageSizeOptions: [25, 50, 100, 200] }}
            onChange={({ page: p, sort: s }: any) => { if (p) { setPage(p.index); setSize(p.size); } if (s) setSort({ field: s.field, direction: s.direction }); }}
            columns={[
              { field: 'id', name: 'CVE', width: '170px', sortable: true, render: (id: string, c: CveSummary) => (
                <span><EuiLink onClick={() => history.push(`/cves/${encodeURIComponent(id)}`)}>{id}</EuiLink>{c.kev ? <> <KevBadge ransomware={c.kev_ransomware} due={c.kev_due} /></> : null}
                  {c.status !== 'open' ? <> <EuiBadge color="hollow">{c.status === 'excepted' ? 'excepted' : `${c.excepted_hosts} excepted`}</EuiBadge></> : null}</span>) },
              { field: 'priority', name: 'Priority', width: '80px', sortable: true, render: (p: Priority) => <PriorityBadge priority={p} /> },
              { field: 'risk', name: 'Risk', width: '60px', sortable: true, align: 'right' as const, render: (r: number, c: CveSummary) => <RiskValue risk={r} factors={c.risk_factors} /> },
              { field: 'severity', name: 'Severity', width: '100px', sortable: true, render: (s: Severity, c: CveSummary) => <span><SevBadge severity={s} />{c.score !== undefined ? <small> {c.score}</small> : null}</span> },
              { field: 'epss', name: 'EPSS', width: '70px', sortable: true, align: 'right' as const, render: (e: number | undefined, c: CveSummary) => <EuiToolTip content={typeof c.epss_pct === 'number' ? `probability of exploitation in the next 30 days; higher than ${Math.round(c.epss_pct * 100)}% of all CVEs` : 'no EPSS score'}><span>{fmtEpss(e)}</span></EuiToolTip> },
              { field: 'packages', name: 'Package(s)', truncateText: true, render: (p: string[]) => p.slice(0, 3).join(', ') + (p.length > 3 ? ` +${p.length - 3}` : '') },
              { field: 'hosts_count', name: 'Hosts', width: '60px', sortable: true, align: 'right' as const },
              { field: 'fixable_hosts', name: 'Fix', width: '110px', sortable: true, render: (n: number, c: CveSummary) => (
                n ? <EuiText size="s" color="success">update {n}/{c.hosts_count}</EuiText>
                  : c.reboot_fix_hosts ? <EuiToolTip content="A newer kernel without this CVE is already installed — reboot to activate it"><EuiText size="s" color="warning">reboot {c.reboot_fix_hosts}/{c.hosts_count}</EuiText></EuiToolTip>
                    : <EuiText size="s" color="subdued">—</EuiText>) },
              { field: 'first_detected_at', name: 'Age', width: '70px', sortable: true, render: (d: string) => `${daysSince(d)}d` },
              { field: 'sla_due_at', name: 'SLA', width: '110px', sortable: true, render: (d: string | undefined, c: CveSummary) => (c.overdue ? <EuiText size="s" color="danger">overdue {Math.abs(daysSince(d) ?? 0)}d</EuiText> : `${fmtDate(d)}`) },
            ]}
            tableLayout="auto"
          />
        </>
      )}
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
      {excFor && <ExceptionFlyout api={api} core={core} cves={excFor} onClose={() => setExcFor(null)} onSaved={() => { setSelected([]); setTimeout(reload, 4000); }} />}
    </>
  );
};
