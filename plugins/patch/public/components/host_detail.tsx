import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiBasicTable, EuiInMemoryTable, EuiButton, EuiButtonEmpty, EuiDescriptionList, EuiFlexGroup, EuiFlexItem, EuiLink, EuiPanel, EuiSpacer, EuiText, EuiTitle, EuiHealth, EuiTabbedContent, EuiBadge,
  EuiFieldSearch, EuiSwitch, EuiToolTip, EuiCallOut, EuiSelect, EuiFieldText, EuiFormRow,
} from '@elastic/eui';
import { PatchUpdate, RebootPolicy, VulnRow, Severity, Priority, PatchHost } from '../../common';
import { FixCell } from './cve_detail';
import { ExceptionFlyout } from './exception_flyout';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, SevBadge, ScoreBar, OsIcon, ComplianceBadge, ago, fmtTs, fmtBytes, daysSince, useAsync, RebootSelect, PriorityBadge, KevBadge, RiskValue, fmtEpss, CRITICALITY_LABEL } from './common';

/** Asset context: criticality 1-5, internet exposure, owner — feeds the risk score. */
const ContextEditor = ({ api, core, host, canWrite, onSaved }: { api: any; core: any; host: PatchHost; canWrite: boolean; onSaved: () => void }) => {
  const [crit, setCrit] = useState<string>(host.criticality_override ? String(host.criticality_override) : '');
  const [inet, setInet] = useState(Boolean(host.internet_facing));
  const [owner, setOwner] = useState(host.owner ?? '');
  const [saving, setSaving] = useState(false);
  const dirty = crit !== (host.criticality_override ? String(host.criticality_override) : '') || inet !== Boolean(host.internet_facing) || owner !== (host.owner ?? '');
  const save = async () => {
    setSaving(true);
    try { await api.hostContext(host.id, { criticality_override: crit ? Number(crit) : null, internet_facing: inet, owner }); core.notifications.toasts.addSuccess('Asset context saved — risk is being re-scored'); setTimeout(onSaved, 4000); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setSaving(false); }
  };
  return (
    <EuiFlexGroup gutterSize="s" alignItems="flexEnd" wrap responsive={false}>
      <EuiFlexItem grow={false} style={{ minWidth: 190 }}>
        <EuiFormRow label="Criticality" display="rowCompressed">
          <EuiSelect compressed disabled={!canWrite} value={crit} onChange={(e) => setCrit(e.target.value)} options={[{ value: '', text: `from groups (${host.criticality_override ? '—' : host.criticality ?? 3})` }, ...[1, 2, 3, 4, 5].map((n) => ({ value: String(n), text: CRITICALITY_LABEL[n] }))]} />
        </EuiFormRow>
      </EuiFlexItem>
      <EuiFlexItem grow={false}><EuiFormRow display="rowCompressed" hasEmptyLabelSpace><EuiSwitch compressed disabled={!canWrite} label="Internet-facing" checked={inet} onChange={(e) => setInet(e.target.checked)} /></EuiFormRow></EuiFlexItem>
      <EuiFlexItem style={{ minWidth: 140 }}><EuiFormRow label="Owner" display="rowCompressed"><EuiFieldText compressed disabled={!canWrite} value={owner} onChange={(e) => setOwner(e.target.value)} placeholder="team / person" /></EuiFormRow></EuiFlexItem>
      {canWrite && <EuiFlexItem grow={false}><EuiButton size="s" isDisabled={!dirty} isLoading={saving} onClick={save}>Save</EuiButton></EuiFlexItem>}
    </EuiFlexGroup>
  );
};
import { RunFlyout, RunsTable } from './run_flyout';

export const HostPage = ({ api, core, id }: AppDeps & { id: string }) => {
  const history = useHistory();
  const { data, error, reload } = useAsync(() => api.host(id), [id], { intervalMs: 60000 });
  const { data: status } = useAsync(() => api.status(), []);
  const { data: settings } = useAsync(() => api.settings(), []);
  const [selected, setSelected] = useState<PatchUpdate[]>([]);
  const [reboot, setReboot] = useState<RebootPolicy | undefined>();
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [q, setQ] = useState('');
  const [secOnly, setSecOnly] = useState(false);
  const [showInactive, setShowInactive] = useState(false);
  const [excFor, setExcFor] = useState<string[] | null>(null);
  if (error) return <ErrorCallout error={error} title="Could not load the host" />;
  if (!data) return <Loading />;
  const { host, updates, vulns, runs } = data;
  const canAct = Boolean(status?.can_write && status.forensics && host.client_id);
  const policy = reboot ?? settings?.default_reboot ?? 'if_required';
  const act = async (what: string, fn: () => Promise<{ id: string }>, msg: string) => {
    setBusy(what);
    try { const run = await fn(); core.notifications.toasts.addSuccess(msg); setOpenRun(run.id); setSelected([]); setTimeout(reload, 3000); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(null); }
  };
  const exclude = async (u: PatchUpdate) => {
    try { await api.exclude(u.id, !u.excluded, u.excluded ? '' : 'pinned from the host page'); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const shownUpdates = updates.filter((u) => (!secOnly || u.security) && (!q || `${u.name} ${u.title ?? ''} ${u.kb ?? ''} ${u.cves.join(' ')}`.toLowerCase().includes(q.toLowerCase())));
  const overdueTotal = host.vulns_overdue.Critical + host.vulns_overdue.High + host.vulns_overdue.Medium + host.vulns_overdue.Low;

  const updatesTab = (
    <>
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem grow={2}><EuiFieldSearch fullWidth placeholder="Package, title, KB or CVE" value={q} onChange={(e) => setQ(e.target.value)} isClearable /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSwitch label="Security only" checked={secOnly} onChange={(e) => setSecOnly(e.target.checked)} compressed /></EuiFlexItem>
        {canAct && (
          <>
            <EuiFlexItem grow={false}><RebootSelect value={policy} onChange={setReboot} /></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="wrench" isDisabled={!selected.length} isLoading={busy === 'sel'} onClick={() => act('sel', () => api.patchHost(host.id, { mode: 'packages', packages: selected.map((u) => u.name), cves: [] }, policy), `Installing ${selected.length} update(s)`)}>Install selected ({selected.length})</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="wrench" isDisabled={!host.updates_security} isLoading={busy === 'sec'} onClick={() => act('sec', () => api.patchHost(host.id, { mode: 'security', packages: [], cves: [] }, policy), 'Installing all security updates')}>All security</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="wrench" isDisabled={!host.updates_total} isLoading={busy === 'all'} onClick={() => { if (window.confirm(`Install all ${host.updates_total} pending updates on ${host.agent_name}?`)) act('all', () => api.patchHost(host.id, { mode: 'all', packages: [], cves: [] }, policy), 'Installing every pending update'); }}>Everything</EuiButton></EuiFlexItem>
          </>
        )}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      {!host.scanned_at ? <EuiText size="s" color="subdued">This host has not been scanned for updates yet.</EuiText> : (
        <EuiInMemoryTable<PatchUpdate>
          items={shownUpdates} itemId="id" isSelectable={canAct}
          pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 250] }}
          selection={canAct ? { onSelectionChange: setSelected, selectable: (u: PatchUpdate) => !u.excluded } : undefined}
          tableLayout="auto"
          columns={[
            { field: 'name', name: host.os === 'windows' ? 'Update' : 'Package', render: (n: string, u: PatchUpdate) => (
              <span>{u.title ?? n}{u.kb ? <> <EuiBadge color="hollow">{u.kb}</EuiBadge></> : null}{u.excluded ? <> <EuiToolTip content={`${u.excluded_by}: ${u.excluded_note ?? ''}`}><EuiBadge color="hollow" iconType="lock">excluded</EuiBadge></EuiToolTip></> : null}{u.title ? <><br /><EuiText size="xs" color="subdued">{n}</EuiText></> : null}</span>) },
            { field: 'security', name: 'Type', width: '110px', render: (s: boolean, u: PatchUpdate) => (s ? <EuiBadge color="danger">security</EuiBadge> : <EuiBadge color="hollow">{u.categories?.[0] ?? 'update'}</EuiBadge>) },
            { field: 'current', name: 'Installed', render: (v?: string) => v ?? <EuiText size="xs" color="subdued">new</EuiText> },
            { field: 'candidate', name: 'Available', render: (v?: string, u?: PatchUpdate) => (u?.os === 'windows' ? (u.downloaded ? 'downloaded' : fmtBytes(u.size)) : v ?? '—') },
            { field: 'cves', name: 'Fixes', render: (c: string[], u: PatchUpdate) => (c.length ? <span>{u.max_severity && <SevBadge severity={u.max_severity} />} <EuiLink onClick={() => history.push(`/cves?host=${encodeURIComponent(host.id)}&package=${encodeURIComponent(u.name)}`)}>{c.length} CVE(s)</EuiLink></span> : <EuiText size="xs" color="subdued">—</EuiText>) },
            { field: 'source', name: 'Source', width: '160px', truncateText: true, render: (v?: string) => v ?? '—' },
            { field: 'first_seen', name: 'Pending since', width: '110px', render: (v: string) => `${daysSince(v)}d` },
            ...(canAct ? [{ name: '', width: '60px', actions: [{ name: 'Exclude', description: 'Exclude from / include in patch runs', icon: 'lock' as const, type: 'icon' as const, onClick: exclude }] }] : []),
          ]}
        />
      )}
    </>
  );

  const vulnsTab = (
    <>
      <EuiSpacer size="s" />
      {vulns.length >= 10000 && <EuiText size="xs" color="subdued">Showing the first 10 000 findings (highest severity first).</EuiText>}
      {(host.vulns_inactive_kernel ?? 0) > 0 && <EuiSwitch compressed label={`Show ${host.vulns_inactive_kernel} finding(s) on kernels that are installed but not running`} checked={showInactive} onChange={(e) => setShowInactive(e.target.checked)} />}
      <EuiSpacer size="s" />
      {vulns.length === 0 ? <EuiText size="s" color="subdued">The vulnerability detector reports nothing for this host.</EuiText> : (
        // In-memory table: 10 000 rows are sorted/filtered in memory but only one page is rendered.
        <EuiInMemoryTable<VulnRow>
          items={showInactive ? vulns : vulns.filter((r) => !r.inactive_kernel)}
          itemId={(r: VulnRow) => `${r.cve}:${r.package}`}
          tableLayout="auto"
          pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 250] }}
          sorting={{ sort: { field: 'risk', direction: 'desc' } }}
          search={{
            box: { incremental: true, placeholder: 'CVE, package…' },
            filters: [
              { type: 'field_value_selection', field: 'severity', name: 'Severity', multiSelect: 'or', options: ['Critical', 'High', 'Medium', 'Low', 'Untriaged'].map((v) => ({ value: v })) },
              { type: 'field_value_selection', field: 'priority', name: 'Priority', multiSelect: 'or', options: ['P1', 'P2', 'P3', 'P4'].map((v) => ({ value: v })) },
              { type: 'field_value_toggle', field: 'kev', name: 'KEV', value: true },
              { type: 'field_value_toggle', field: 'fix_available', name: 'Update available', value: true },
              { type: 'field_value_toggle', field: 'fixed_by_reboot', name: 'Fixed by reboot', value: true },
            ],
          }}
          columns={[
            { field: 'cve', name: 'CVE', width: '180px', sortable: true, render: (id: string, r: VulnRow) => <span><EuiLink onClick={() => history.push(`/cves/${encodeURIComponent(id)}`)}>{id}</EuiLink>{r.kev ? <> <KevBadge /></> : null}</span> },
            { field: 'priority', name: 'Prio', width: '60px', sortable: true, render: (p?: Priority) => <PriorityBadge priority={p} /> },
            { field: 'risk', name: 'Risk', width: '55px', sortable: true, align: 'right' as const, render: (r?: number) => <RiskValue risk={r} /> },
            { field: 'severity', name: 'Severity', width: '100px', sortable: true, render: (s: Severity, r: VulnRow) => <span><SevBadge severity={s} />{r.score !== undefined ? <small> {r.score}</small> : null}</span> },
            { field: 'epss', name: 'EPSS', width: '60px', sortable: true, align: 'right' as const, render: (e?: number) => fmtEpss(e) },
            { field: 'package', name: 'Package', sortable: true, render: (p: string, r: VulnRow) => `${p}${r.version ? ` ${r.version}` : ''}` },
            { field: 'condition', name: 'Vulnerable when', truncateText: true, render: (v?: string) => v ?? '—' },
            { field: 'fix_available', name: 'Fix', width: '240px', sortable: true, render: (_: boolean, r: VulnRow) => <FixCell r={r} /> },
            { field: 'detected_at', name: 'Detected', width: '90px', sortable: true, render: (d: string) => `${daysSince(d)}d ago` },
            ...(status?.can_write ? [{ name: '', width: '40px', actions: [{ name: 'Exception', description: 'Record an exception for this CVE on this host', icon: 'checkInCircleFilled' as const, type: 'icon' as const, onClick: (r: VulnRow) => setExcFor([r.cve]) }] }] : []),
          ]}
        />
      )}
    </>
  );

  return (
    <>
      <EuiButtonEmpty size="xs" iconType="arrowLeft" onClick={() => history.push('/hosts')}>Hosts</EuiButtonEmpty>
      <EuiFlexGroup alignItems="center" responsive={false} wrap>
        <EuiFlexItem grow={false}><EuiTitle size="m"><h2><OsIcon os={host.os} name={host.os_name} /> {host.agent_name}</h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><ComplianceBadge compliance={host.compliance} /></EuiFlexItem>
        <EuiFlexItem grow={false} style={{ width: 200 }}><ScoreBar score={host.score} compliance={host.compliance} /></EuiFlexItem>
        <EuiFlexItem />
        {canAct && (
          <>
            <EuiFlexItem grow={false}><EuiButton size="s" iconType="search" isLoading={busy === 'scan'} onClick={() => act('scan', () => api.scanHost(host.id), 'Scan started')}>Scan now</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" color="warning" iconType="refresh" isLoading={busy === 'reboot'} onClick={() => { if (window.confirm(`Reboot ${host.agent_name} in 60 seconds?`)) act('reboot', () => api.rebootHost(host.id), 'Reboot issued'); }}>Reboot</EuiButton></EuiFlexItem>
          </>
        )}
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {host.scan_error && <><EuiCallOut size="s" color="warning" iconType="alert" title={host.scanned_at ? 'The last scan reported warnings' : 'The last scan failed'}>{host.scan_error}</EuiCallOut><EuiSpacer size="s" /></>}
      {(host.vulns_fixed_by_reboot ?? 0) > 0 && (
        <><EuiCallOut size="s" color="warning" iconType="refresh" title={`A reboot clears ${host.vulns_fixed_by_reboot} kernel CVE(s)`}>
          Running kernel <code>{host.running_kernel}</code>; kernel <code>{host.pending_kernel}</code> is already installed and does not have them. {canAct && <EuiLink onClick={() => { if (window.confirm(`Reboot ${host.agent_name} in 60 seconds?`)) act('reboot', () => api.rebootHost(host.id), 'Reboot issued'); }}>Reboot now</EuiLink>}
        </EuiCallOut><EuiSpacer size="s" /></>
      )}
      {(host.vulns_inactive_kernel ?? 0) > 0 && (
        <><EuiCallOut size="s" color="primary" iconType="iInCircle" title={`${host.vulns_inactive_kernel} finding(s) on kernels that are installed but not running are not counted`}>
          Only the running kernel ({host.running_kernel}) is exposed. Old kernels kept for rollback still show up in the detector; <code>apt autoremove --purge</code> (or <code>dnf remove --oldinstallonly</code>) removes them for good.
        </EuiCallOut><EuiSpacer size="s" /></>
      )}
      {((host.vulns_fix_not_offered ?? 0) + (host.vulns_fix_esm ?? 0)) > 0 && (
        <><EuiCallOut size="s" color="warning" iconType="alert" title="The vendor has published fixes this host is not being offered">
          {host.vulns_fix_not_offered > 0 && <p>{host.vulns_fix_not_offered} finding(s): the fixed version is in the vendor's security feed but the host's package sources don't offer it. Usually a missing <code>-security</code> pocket / repository, a pinned mirror, or a stale package index — check <code>/etc/apt/sources.list.d/</code> (or the yum repos) and re-scan.</p>}
          {host.vulns_fix_esm > 0 && <p>{host.vulns_fix_esm} finding(s): the fix is only published to Ubuntu Pro (ESM). Attach the host with <code>pro attach</code> (free for up to 5 machines) or accept the risk with an exception.</p>}
        </EuiCallOut><EuiSpacer size="s" /></>
      )}
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiDescriptionList type="column" compressed listItems={[
              { title: 'Agent', description: `${host.id} · ${host.agent_status ?? '—'} · ${host.ip ?? ''}` },
              { title: 'Groups', description: host.groups.join(', ') || '—' },
              { title: 'OS', description: `${host.os_name ?? host.os}${host.kernel ? ` (${host.kernel})` : ''}` },
              ...(host.pending_kernel ? [{ title: 'Kernel', description: `running ${host.running_kernel}, newer ${host.pending_kernel} installed (needs reboot)` }] : []),
              ...(host.owner ? [{ title: 'Owner', description: host.owner }] : []),
              { title: 'Package manager', description: host.pkg_manager ?? '—' },
              { title: 'Forensics client', description: host.client_id ? <span>{host.client_online ? <EuiHealth color="success">online</EuiHealth> : <EuiHealth color="danger">offline</EuiHealth>} <small>{host.client_id}</small></span> : 'none enrolled — scans and patching unavailable' },
              { title: 'Last boot', description: host.last_boot ? `${fmtTs(host.last_boot)} (${daysSince(host.last_boot)} days up)` : '—' },
              { title: 'Reboot', description: host.reboot_required ? <EuiText size="s" color="warning">pending since {ago(host.reboot_pending_since)}{host.reboot_reason ? ` — ${host.reboot_reason}` : ''}</EuiText> : 'not required' },
              { title: 'Last scan', description: `${ago(host.scanned_at)}${host.scan_duration_ms ? ` (${(host.scan_duration_ms / 1000).toFixed(0)}s)` : ''}` },
              { title: 'Last patched', description: ago(host.last_patched_at) },
            ]} />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Why this score</h3></EuiTitle>
            <EuiSpacer size="s" />
            {host.deductions.length === 0 ? <EuiText size="s" color="success">No deductions — nothing pending, nothing overdue.</EuiText> : (
              <EuiBasicTable<{ reason: string; points: number }> items={host.deductions} tableLayout="auto" columns={[{ field: 'reason', name: 'Finding' }, { field: 'points', name: 'Points', width: '70px', align: 'right' as const, render: (p: number) => `−${p}` }]} />
            )}
            <EuiSpacer size="s" />
            <EuiText size="s">
              <SevBadge severity="Critical" count={host.vulns.Critical} /> <SevBadge severity="High" count={host.vulns.High} /> <SevBadge severity="Medium" count={host.vulns.Medium} /> <SevBadge severity="Low" count={host.vulns.Low} />
              {' '}· {overdueTotal} past SLA · {host.vulns_fixable} fixable with pending updates{host.vulns_excepted ? ` · ${host.vulns_excepted} excepted` : ''}
            </EuiText>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiFlexGroup alignItems="center" responsive={false} gutterSize="s">
              <EuiFlexItem grow={false}><EuiTitle size="xs"><h3>Risk</h3></EuiTitle></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiText size="m"><RiskValue risk={host.risk ?? 0} max={1000} /> <small>/ 1000</small></EuiText></EuiFlexItem>
              <EuiFlexItem />
              <EuiFlexItem grow={false}>{host.kev_count ? <KevBadge /> : null} <PriorityBadge priority="P1" count={host.priority?.P1 ?? 0} /> <PriorityBadge priority="P2" count={host.priority?.P2 ?? 0} /></EuiFlexItem>
            </EuiFlexGroup>
            <EuiSpacer size="s" />
            {(host.risk_factors ?? []).length === 0 ? <EuiText size="s" color="success">No open prioritised CVEs.</EuiText> : <EuiText size="s"><ul>{host.risk_factors.map((f, i) => <li key={i}>{f}</li>)}</ul></EuiText>}
            <EuiSpacer size="s" />
            <ContextEditor api={api} core={core} host={host} canWrite={Boolean(status?.can_write)} onSaved={reload} />
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiTabbedContent tabs={[
        { id: 'updates', name: `Available updates (${host.updates_total})`, content: updatesTab },
        { id: 'vulns', name: `Vulnerabilities (${host.vulns_total})`, content: vulnsTab },
        { id: 'runs', name: `History (${runs.length})`, content: <><EuiSpacer size="s" /><RunsTable runs={runs} onOpen={setOpenRun} /></> },
      ]} />
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
      {excFor && <ExceptionFlyout api={api} core={core} cves={excFor} agent={{ id: host.id, name: host.agent_name }} onClose={() => setExcFor(null)} onSaved={() => setTimeout(reload, 4000)} />}
    </>
  );
};
