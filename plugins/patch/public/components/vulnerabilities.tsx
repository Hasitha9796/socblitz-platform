import React, { useEffect, useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiBasicTable, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiLink, EuiSpacer, EuiText, EuiFilterGroup, EuiFilterButton, EuiComboBox, EuiButton } from '@elastic/eui';
import { CveSummary, SEVERITIES, Severity } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, fmtDate, daysSince, useAsync } from './common';
import { RunFlyout } from './run_flyout';

const useQuery = () => new URLSearchParams(useLocation().search);

export const VulnerabilitiesPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const qs = useQuery();
  const [severity, setSeverity] = useState<Severity[]>((qs.get('severity')?.split(',').filter(Boolean) as Severity[]) ?? []);
  const [overdue, setOverdue] = useState<boolean | undefined>(qs.get('overdue') === 'true' ? true : undefined);
  const [fixable, setFixable] = useState<boolean | undefined>(qs.get('fixable') === 'true' ? true : undefined);
  const [host] = useState<string | undefined>(qs.get('host') ?? undefined);
  const [pkg] = useState<string | undefined>(qs.get('package') ?? undefined);
  const [q, setQ] = useState(qs.get('q') ?? '');
  const [page, setPage] = useState(0);
  const [size, setSize] = useState(50);
  const [sort, setSort] = useState<{ field: string; direction: 'asc' | 'desc' }>({ field: 'severity', direction: 'desc' });
  const [selected, setSelected] = useState<CveSummary[]>([]);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const { data, error, loading } = useAsync(
    () => api.cves({ severity: severity.join(',') || undefined, overdue, fixable, host, package: pkg, q: q || undefined, page, size, sort: sort.field, dir: sort.direction }),
    [severity.join(','), overdue, fixable, host, pkg, q, page, size, sort.field, sort.direction]
  );
  const { data: status } = useAsync(() => api.status(), []);
  useEffect(() => { setPage(0); }, [severity, overdue, fixable, q]);

  const patchSelected = async () => {
    setBusy(true);
    try {
      const hosts = [...new Set(selected.flatMap((c) => c.hosts))];
      const run = await api.patch({ mode: 'agents', agents: hosts, groups: [] }, { mode: 'cves', cves: selected.map((c) => c.id), packages: [] });
      core.notifications.toasts.addSuccess(`Patch run started on ${run.targets_total} host(s)`);
      setOpenRun(run.id);
      setSelected([]);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };

  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem grow={2}><EuiFieldSearch fullWidth placeholder="CVE id, package or words from the description" value={q} onChange={(e) => setQ(e.target.value)} isClearable /></EuiFlexItem>
        <EuiFlexItem grow={2}>
          <EuiComboBox placeholder="Severity" options={SEVERITIES.map((s) => ({ label: s }))} selectedOptions={severity.map((s) => ({ label: s }))} onChange={(sel) => setSeverity(sel.map((s) => s.label as Severity))} isClearable />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFilterGroup>
            <EuiFilterButton hasActiveFilters={overdue === true} onClick={() => setOverdue(overdue ? undefined : true)}>Past SLA</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={fixable === true} onClick={() => setFixable(fixable === true ? undefined : true)}>Fix available</EuiFilterButton>
            <EuiFilterButton hasActiveFilters={fixable === false} onClick={() => setFixable(fixable === false ? undefined : false)}>No fix yet</EuiFilterButton>
          </EuiFilterGroup>
        </EuiFlexItem>
        {(host || pkg) && <EuiFlexItem grow={false}><EuiText size="s">filtered by {host ? `host ${host}` : `package ${pkg}`} — <EuiLink onClick={() => history.push('/cves')}>clear</EuiLink></EuiText></EuiFlexItem>}
        {status?.can_write && status.forensics && <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="wrench" isDisabled={!selected.length} isLoading={busy} onClick={patchSelected}>Patch {selected.length ? `${selected.length} CVE(s)` : 'selected'}</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      {!data && loading ? <Loading /> : data && (
        <>
          <EuiText size="xs" color="subdued">{data.total} CVE(s) · the same CVE on many hosts is one row · "fixable" counts hosts where the affected package has an update pending</EuiText>
          <EuiSpacer size="xs" />
          <EuiBasicTable
            items={data.items}
            itemId="id"
            loading={loading}
            selection={{ selectable: (c: CveSummary) => c.fixable_hosts > 0, selectableMessage: (s: boolean) => (s ? '' : 'no update fixes this yet'), onSelectionChange: setSelected }}
            isSelectable
            sorting={{ sort: sort as any }}
            pagination={{ pageIndex: page, pageSize: size, totalItemCount: data.total, pageSizeOptions: [25, 50, 100, 200] }}
            onChange={({ page: p, sort: s }: any) => { if (p) { setPage(p.index); setSize(p.size); } if (s) setSort({ field: s.field, direction: s.direction }); }}
            columns={[
              { field: 'id', name: 'CVE', width: '160px', sortable: true, render: (id: string) => <EuiLink onClick={() => history.push(`/cves/${encodeURIComponent(id)}`)}>{id}</EuiLink> },
              { field: 'severity', name: 'Severity', width: '110px', sortable: true, render: (s: Severity) => <SevBadge severity={s} /> },
              { field: 'score', name: 'CVSS', width: '70px', sortable: true, align: 'right' as const, render: (s?: number) => s ?? '—' },
              { field: 'packages', name: 'Package(s)', truncateText: true, render: (p: string[]) => p.slice(0, 4).join(', ') + (p.length > 4 ? ` +${p.length - 4}` : '') },
              { field: 'hosts_count', name: 'Hosts', width: '70px', sortable: true, align: 'right' as const },
              { field: 'fixable_hosts', name: 'Fixable', width: '80px', sortable: true, align: 'right' as const, render: (n: number, c: CveSummary) => (n ? <EuiText size="s" color="success">{n}/{c.hosts_count}</EuiText> : <EuiText size="s" color="subdued">—</EuiText>) },
              { field: 'first_detected_at', name: 'Detected', width: '120px', sortable: true, render: (d: string) => `${daysSince(d)}d ago` },
              { field: 'sla_due_at', name: 'SLA', width: '120px', sortable: true, render: (d: string | undefined, c: CveSummary) => (c.overdue ? <EuiText size="s" color="danger">overdue {Math.abs(daysSince(d) ?? 0)}d</EuiText> : `${fmtDate(d)}`) },
              { field: 'published_at', name: 'Published', width: '110px', sortable: true, render: (d?: string) => fmtDate(d) },
            ]}
            tableLayout="auto"
          />
        </>
      )}
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};
