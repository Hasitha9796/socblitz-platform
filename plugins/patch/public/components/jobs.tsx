import React, { useState } from 'react';
import { Route, Switch, useHistory, useLocation } from 'react-router-dom';
import {
  EuiBasicTable, EuiButton, EuiButtonEmpty, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiFlyoutFooter, EuiTitle, EuiForm, EuiFormRow,
  EuiFieldText, EuiTextArea, EuiSwitch, EuiSelect, EuiRadioGroup, EuiComboBox, EuiFieldNumber, EuiBadge, EuiTabs, EuiTab, EuiCallOut, EuiPanel, EuiButtonIcon, EuiHealth, EuiToolTip,
} from '@elastic/eui';
import { PatchJob, PatchSelection, Rollout, describeSelection, describeTargets, Priority } from '../../common';
import type { AppDeps } from './app';
import type { JobInput } from '../services/api';
import { ErrorCallout, Loading, RunStatusBadge, TargetPicker, RebootSelect, fmtTs, ago, inFuture, useAsync } from './common';
import { RunFlyout, RunsTable } from './run_flyout';

const EMPTY: JobInput = {
  name: '', description: '', targets: { mode: 'all', groups: [], agents: [] }, selection: { mode: 'security', packages: [], cves: [] }, reboot: 'if_required',
  schedule: { type: 'cron', cron: '0 3 * * 6' }, enabled: true,
};

const DEFAULT_ROLLOUT: Rollout = {
  enabled: false, soak_hours: 24, min_success_pct: 90, approve_tested_only: true,
  rings: [{ name: 'Test', targets: { mode: 'groups', groups: [], agents: [] } }, { name: 'Production', targets: { mode: 'all', groups: [], agents: [] } }],
};

const describeSchedule = (s: PatchJob['schedule']) =>
  s.type === 'manual' ? 'manual' : s.type === 'once' ? `once at ${fmtTs(s.at)}` : s.type === 'interval' ? `every ${s.every_hours}h` : `cron ${s.cron}`;

const JobEditor = ({ api, core, job, onClose, onSaved }: AppDeps & { job?: PatchJob; onClose: () => void; onSaved: () => void }) => {
  const [v, setV] = useState<JobInput>(job ? { name: job.name, description: job.description, targets: job.targets, selection: job.selection, reboot: job.reboot, schedule: job.schedule, enabled: job.enabled, rollout: job.rollout } : EMPTY);
  const ro: Rollout = v.rollout ?? DEFAULT_ROLLOUT;
  const setRo = (patch: Partial<Rollout>) => setV({ ...v, rollout: { ...ro, ...patch } });
  const setRing = (i: number, patch: Partial<Rollout['rings'][number]>) => setRo({ rings: ro.rings.map((r, j) => (j === i ? { ...r, ...patch } : r)) });
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const { data: fleet } = useAsync(() => api.agents(), []);
  const { data: settings } = useAsync(() => api.settings(), []);
  const { data: pkgs } = useAsync(() => api.updates({ size: 1 }), []);
  const set = (patch: Partial<JobInput>) => setV({ ...v, ...patch });
  const sel = (patch: Partial<PatchSelection>) => set({ selection: { ...v.selection, ...patch } });
  const save = async () => {
    setSaving(true); setErr(null);
    try { if (job) await api.updateJob(job.id, v); else await api.createJob(v); onSaved(); onClose(); core.notifications.toasts.addSuccess(`Job "${v.name}" saved`); }
    catch (e: any) { setErr(e.message); } finally { setSaving(false); }
  };
  const pkgOpts = (pkgs?.packages ?? []).map((p) => ({ label: p.title ? `${p.title} (${p.name})` : p.name, value: p.name }));
  return (
    <EuiFlyout onClose={onClose} size="m" ownFocus>
      <EuiFlyoutHeader hasBorder><EuiTitle size="m"><h2>{job ? `Edit "${job.name}"` : 'New patch job'}</h2></EuiTitle></EuiFlyoutHeader>
      <EuiFlyoutBody>
        <ErrorCallout error={err} />
        <EuiForm component="form">
          <EuiFormRow label="Name" fullWidth><EuiFieldText fullWidth value={v.name} onChange={(e) => set({ name: e.target.value })} /></EuiFormRow>
          <EuiFormRow label="Description" fullWidth><EuiTextArea fullWidth rows={2} value={v.description} onChange={(e) => set({ description: e.target.value })} /></EuiFormRow>
          <EuiFormRow fullWidth helpText="Test-and-approve: install on a test ring first, wait (soak), and only promote to the next ring if enough hosts succeeded. Later rings install only the packages earlier rings installed successfully.">
            <EuiSwitch label="Staged rollout (rings)" checked={ro.enabled} onChange={(e) => setRo({ enabled: e.target.checked })} />
          </EuiFormRow>
          {!ro.enabled ? (
            <EuiFormRow label="Targets" fullWidth><TargetPicker value={v.targets} onChange={(t) => set({ targets: t })} agents={fleet?.agents ?? []} groups={fleet?.groups ?? []} /></EuiFormRow>
          ) : (
            <>
              {ro.rings.map((r, i) => (
                <EuiPanel key={i} hasBorder hasShadow={false} paddingSize="s" style={{ marginBottom: 8 }}>
                  <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
                    <EuiFlexItem grow={false}><EuiBadge>Ring {i + 1}</EuiBadge></EuiFlexItem>
                    <EuiFlexItem><EuiFieldText compressed value={r.name} placeholder="name" onChange={(e) => setRing(i, { name: e.target.value })} /></EuiFlexItem>
                    <EuiFlexItem grow={false}><EuiButtonIcon iconType="trash" color="danger" aria-label="remove ring" isDisabled={ro.rings.length <= 1} onClick={() => setRo({ rings: ro.rings.filter((_, j) => j !== i) })} /></EuiFlexItem>
                  </EuiFlexGroup>
                  <EuiSpacer size="s" />
                  <TargetPicker value={r.targets} onChange={(t) => setRing(i, { targets: t })} agents={fleet?.agents ?? []} groups={fleet?.groups ?? []} />
                  {r.targets.mode === 'all' && i > 0 && <EuiText size="xs" color="subdued">= every host not covered by an earlier ring</EuiText>}
                </EuiPanel>
              ))}
              <EuiButtonEmpty size="s" iconType="plusInCircle" isDisabled={ro.rings.length >= 10} onClick={() => setRo({ rings: [...ro.rings, { name: '', targets: { mode: 'groups', groups: [], agents: [] } }] })}>Add ring</EuiButtonEmpty>
              <EuiFlexGroup gutterSize="s">
                <EuiFlexItem><EuiFormRow label="Soak between rings (hours)"><EuiFieldNumber min={0} value={ro.soak_hours} onChange={(e) => setRo({ soak_hours: Number(e.target.value) })} /></EuiFormRow></EuiFlexItem>
                <EuiFlexItem><EuiFormRow label="Promote when success ≥ (%)"><EuiFieldNumber min={0} max={100} value={ro.min_success_pct} onChange={(e) => setRo({ min_success_pct: Number(e.target.value) })} /></EuiFormRow></EuiFlexItem>
              </EuiFlexGroup>
              <EuiFormRow fullWidth><EuiSwitch label="Later rings install only what earlier rings installed successfully" checked={ro.approve_tested_only} onChange={(e) => setRo({ approve_tested_only: e.target.checked })} /></EuiFormRow>
            </>
          )}
          <EuiFormRow label="What to install" fullWidth>
            <EuiRadioGroup idSelected={v.selection.mode} onChange={(id) => sel({ mode: id as PatchSelection['mode'] })} options={[
              { id: 'security', label: 'All pending security updates' },
              { id: 'all', label: 'Every pending update' },
              { id: 'risk', label: 'Risk-based: whatever fixes prioritised CVEs (e.g. auto-remediate CISA KEV)' },
              { id: 'packages', label: 'Specific packages / updates' },
              { id: 'cves', label: 'Whatever fixes specific CVEs' },
            ]} />
          </EuiFormRow>
          {v.selection.mode === 'risk' && (
            <EuiFlexGroup gutterSize="s" alignItems="center">
              <EuiFlexItem><EuiFormRow label="Fix CVEs at priority">
                <EuiSelect value={v.selection.min_priority ?? 'P1'} disabled={v.selection.kev_only} onChange={(e) => sel({ min_priority: e.target.value as Priority })} options={[{ value: 'P1', text: 'P1 only (act now)' }, { value: 'P2', text: 'P1 and P2' }, { value: 'P3', text: 'P1 to P3' }, { value: 'P4', text: 'everything with a CVE' }]} />
              </EuiFormRow></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiFormRow hasEmptyLabelSpace><EuiSwitch label="Only CISA KEV" checked={Boolean(v.selection.kev_only)} onChange={(e) => sel({ kev_only: e.target.checked })} /></EuiFormRow></EuiFlexItem>
            </EuiFlexGroup>
          )}
          {v.selection.mode === 'packages' && (
            <EuiFormRow label="Packages" helpText="Type a name and press Enter for packages not currently pending anywhere. Windows updates are matched by KB or update id." fullWidth>
              <EuiComboBox fullWidth options={pkgOpts} selectedOptions={v.selection.packages.map((p) => pkgOpts.find((o) => o.value === p) ?? { label: p, value: p })}
                onChange={(s) => sel({ packages: s.map((o) => o.value as string) })} onCreateOption={(name) => sel({ packages: [...v.selection.packages, name.trim()] })} />
            </EuiFormRow>
          )}
          {v.selection.mode === 'cves' && (
            <EuiFormRow label="CVEs" helpText="Each host gets the pending updates for the packages these CVEs affect on it." fullWidth>
              <EuiComboBox fullWidth noSuggestions selectedOptions={v.selection.cves.map((c) => ({ label: c }))} onChange={(s) => sel({ cves: s.map((o) => o.label) })} onCreateOption={(c) => sel({ cves: [...v.selection.cves, c.trim().toUpperCase()] })} />
            </EuiFormRow>
          )}
          {(settings?.excluded_packages?.length ?? 0) > 0 && <EuiText size="xs" color="subdued">Globally excluded patterns still apply: {settings!.excluded_packages.join(', ')}</EuiText>}
          <EuiFormRow label="Reboot" fullWidth><RebootSelect value={v.reboot} onChange={(r) => set({ reboot: r })} /></EuiFormRow>
          <EuiFormRow label="Schedule" fullWidth>
            <EuiSelect value={v.schedule.type} onChange={(e) => set({ schedule: { ...v.schedule, type: e.target.value as any } })} options={[
              { value: 'manual', text: 'Manual (run from this page)' }, { value: 'once', text: 'Once, at a given time' }, { value: 'interval', text: 'Every N hours' }, { value: 'cron', text: 'Cron expression (maintenance window)' },
            ]} />
          </EuiFormRow>
          {v.schedule.type === 'once' && <EuiFormRow label="Run at (local time)" fullWidth><EuiFieldText type="datetime-local" value={v.schedule.at ? new Date(v.schedule.at).toISOString().slice(0, 16) : ''} onChange={(e) => set({ schedule: { ...v.schedule, at: e.target.value ? new Date(e.target.value).toISOString() : undefined } })} /></EuiFormRow>}
          {v.schedule.type === 'interval' && <EuiFormRow label="Every (hours)" fullWidth><EuiFieldNumber min={1} value={v.schedule.every_hours ?? 24} onChange={(e) => set({ schedule: { ...v.schedule, every_hours: Number(e.target.value) } })} /></EuiFormRow>}
          {v.schedule.type === 'cron' && <EuiFormRow label="Cron (minute hour day month weekday, server local time)" helpText='e.g. "0 3 * * 6" = Saturdays 03:00' fullWidth><EuiFieldText value={v.schedule.cron ?? ''} onChange={(e) => set({ schedule: { ...v.schedule, cron: e.target.value } })} /></EuiFormRow>}
          <EuiFormRow fullWidth><EuiSwitch label="Enabled" checked={v.enabled} onChange={(e) => set({ enabled: e.target.checked })} /></EuiFormRow>
        </EuiForm>
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="spaceBetween"><EuiFlexItem grow={false}><EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty></EuiFlexItem><EuiFlexItem grow={false}><EuiButton fill onClick={save} isLoading={saving} isDisabled={!v.name.trim()}>Save</EuiButton></EuiFlexItem></EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};

const JobsList = ({ api, core }: AppDeps) => {
  const { data, error, loading, reload } = useAsync(() => api.jobs(), [], { intervalMs: 20000 });
  const { data: status } = useAsync(() => api.status(), []);
  const [editing, setEditing] = useState<PatchJob | null | undefined>(undefined);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (j: PatchJob) => {
    setBusy(j.id);
    try { const r = await api.runJob(j.id); core.notifications.toasts.addSuccess(`"${j.name}" started on ${r.targets_total} host(s)`); setOpenRun(r.id); reload(); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(null); }
  };
  const remove = async (j: PatchJob) => {
    if (!window.confirm(`Delete job "${j.name}"? Its run history stays.`)) return;
    try { await api.deleteJob(j.id); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const rollout = async (j: PatchJob, action: 'abort' | 'promote') => {
    if (!window.confirm(action === 'abort' ? `Abort the rollout of "${j.name}"? Hosts already patched stay patched.` : `Promote "${j.name}" to the next ring now, skipping the rest of the soak?`)) return;
    try { await api.rolloutAction(j.id, action); core.notifications.toasts.addSuccess(action === 'abort' ? 'Rollout aborted' : 'Promoted'); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const toggle = async (j: PatchJob) => {
    try { const { id, created_at, updated_at, created_by, last_run_at, last_run_status, next_run_at, rollout_state, ...rest } = j; await api.updateJob(j.id, { ...rest, enabled: !j.enabled }); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  return (
    <>
      <EuiFlexGroup alignItems="center"><EuiFlexItem><EuiText size="s" color="subdued">A job installs a selection of updates on a target set, on a schedule or on demand, and reboots according to its policy. Runs record exactly what each host was asked for and what happened.</EuiText></EuiFlexItem>
        {status?.can_write && <EuiFlexItem grow={false}><EuiButton fill size="s" iconType="plusInCircle" onClick={() => setEditing(null)}>New job</EuiButton></EuiFlexItem>}</EuiFlexGroup>
      <EuiSpacer size="s" />
      {!status?.forensics && <><EuiCallOut size="s" color="warning" title="Jobs cannot run without SocBlitz Digital Forensics" /><EuiSpacer size="s" /></>}
      <ErrorCallout error={error} />
      {!data && loading ? <Loading /> : data && (
        data.length === 0 ? <EuiText size="s" color="subdued">No jobs yet. Common first ones: "Security updates, Saturdays 03:00, staged: Test ring → everything else after 24 h" and "Risk-based, only CISA KEV, every 6 hours, all hosts" (auto-remediation of actively exploited CVEs).</EuiText> : (
          <EuiBasicTable items={data} tableLayout="auto" columns={[
            { field: 'name', name: 'Job', render: (n: string, j: PatchJob) => <span><strong>{n}</strong>{!j.enabled && <> <EuiBadge color="hollow">disabled</EuiBadge></>}{j.description ? <><br /><EuiText size="xs" color="subdued">{j.description}</EuiText></> : null}</span> },
            { field: 'selection', name: 'Installs', render: (s: PatchSelection) => describeSelection(s) },
            { field: 'targets', name: 'On', render: (t: PatchJob['targets'], j: PatchJob) => (j.rollout?.enabled ? <span>{j.rollout.rings.length} rings: {j.rollout.rings.map((r) => r.name || '?').join(' → ')}<br /><EuiText size="xs" color="subdued">soak {j.rollout.soak_hours}h · gate {j.rollout.min_success_pct}%</EuiText></span> : describeTargets(t)) },
            { field: 'rollout_state', name: 'Rollout', render: (st: PatchJob['rollout_state'], j: PatchJob) => (!j.rollout?.enabled || !st ? '—' : (
              <span>
                <EuiToolTip content={st.message}><EuiHealth color={st.status === 'done' ? 'success' : st.status === 'halted' || st.status === 'aborted' ? 'danger' : st.status === 'soaking' ? 'warning' : 'primary'}>ring {st.ring + 1}/{j.rollout.rings.length} {st.status}</EuiHealth></EuiToolTip>
                {st.status === 'soaking' && st.promote_at ? <EuiText size="xs" color="subdued">next ring in {inFuture(st.promote_at)}</EuiText> : null}
                {status?.can_write && (st.status === 'soaking' || st.status === 'halted') && <EuiButtonEmpty size="xs" onClick={() => rollout(j, 'promote')}>promote now</EuiButtonEmpty>}
                {status?.can_write && (st.status === 'running' || st.status === 'soaking' || st.status === 'halted') && <EuiButtonEmpty size="xs" color="danger" onClick={() => rollout(j, 'abort')}>abort</EuiButtonEmpty>}
              </span>)) },
            { field: 'reboot', name: 'Reboot', width: '100px', render: (r: string) => r.replace('_', ' ') },
            { field: 'schedule', name: 'Schedule', render: (s: PatchJob['schedule'], j: PatchJob) => <span>{describeSchedule(s)}{j.next_run_at && j.enabled ? <><br /><EuiText size="xs" color="subdued">next in {inFuture(j.next_run_at)}</EuiText></> : null}</span> },
            { field: 'last_run_status', name: 'Last run', width: '150px', render: (s: PatchJob['last_run_status'], j: PatchJob) => (s ? <span><RunStatusBadge status={s} /> <EuiText size="xs" color="subdued" style={{ display: 'inline' }}>{ago(j.last_run_at)}</EuiText></span> : '—') },
            ...(status?.can_write ? [{ name: '', width: '150px', actions: [
              { name: 'Run now', description: 'Run now', icon: 'play' as const, type: 'icon' as const, onClick: run, enabled: () => Boolean(status.forensics) && !busy },
              { name: 'Enable/disable', description: 'Toggle', icon: 'pause' as const, type: 'icon' as const, onClick: toggle },
              { name: 'Edit', description: 'Edit', icon: 'pencil' as const, type: 'icon' as const, onClick: (j: PatchJob) => setEditing(j) },
              { name: 'Delete', description: 'Delete', icon: 'trash' as const, type: 'icon' as const, color: 'danger' as const, onClick: remove },
            ] }] : []),
          ]} />
        )
      )}
      {editing !== undefined && <JobEditor api={api} core={core} job={editing ?? undefined} onClose={() => setEditing(undefined)} onSaved={reload} />}
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};

const RunsList = ({ api, core }: AppDeps) => {
  const [kind, setKind] = useState<string | undefined>();
  const { data, error, loading } = useAsync(() => api.runs({ kind, limit: 200 }), [kind], { intervalMs: 10000 });
  const [openRun, setOpenRun] = useState<string | null>(null);
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center"><EuiFlexItem grow={false}><EuiText size="s">Show:</EuiText></EuiFlexItem>
        {[undefined, 'patch', 'scan', 'reboot'].map((k) => <EuiFlexItem key={k ?? 'all'} grow={false}><EuiButtonEmpty size="s" onClick={() => setKind(k)} color={kind === k ? 'primary' : 'text'}>{k ?? 'all'}</EuiButtonEmpty></EuiFlexItem>)}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      {!data && loading ? <Loading /> : data && <RunsTable runs={data} onOpen={setOpenRun} />}
      {openRun && <RunFlyout api={api} core={core} runId={openRun} onClose={() => setOpenRun(null)} />}
    </>
  );
};

export const JobsPage = (deps: AppDeps) => {
  const history = useHistory();
  const { pathname } = useLocation();
  const runs = pathname.startsWith('/jobs/runs');
  return (
    <>
      <EuiTabs size="s"><EuiTab isSelected={!runs} onClick={() => history.push('/jobs')}>Jobs</EuiTab><EuiTab isSelected={runs} onClick={() => history.push('/jobs/runs')}>Run history</EuiTab></EuiTabs>
      <EuiSpacer size="m" />
      <Switch>
        <Route path="/jobs/runs" render={() => <RunsList {...deps} />} />
        <Route render={() => <JobsList {...deps} />} />
      </Switch>
    </>
  );
};
