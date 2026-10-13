import React, { useState } from 'react';
import {
  EuiInMemoryTable, EuiButton, EuiButtonEmpty, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiBadge, EuiText, EuiHealth,
  EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiFlyoutFooter, EuiTitle, EuiForm, EuiFormRow, EuiFieldText, EuiSelect,
  EuiFieldNumber, EuiSwitch, EuiConfirmModal, EuiSpacer as Sp, EuiCallOut,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, fmtTime, Unavailable } from './common';
import { TargetPicker, describeTargets } from './target_picker';
import { RunFlyout } from './run_flyout';
import type { Job, Script, JobSchedule, JobTargets } from '../../common';

const runColor = (s?: string) => (s === 'success' ? 'success' : s === 'failed' ? 'danger' : s === 'partial' ? 'warning' : s === 'running' ? 'primary' : 'subdued');
const describeSchedule = (s: JobSchedule): string =>
  s.type === 'manual' ? 'Manual only'
    : s.type === 'once' ? `Once at ${fmtTime(s.at)}`
    : s.type === 'interval' ? `Every ${s.every_minutes} min`
    : `Cron: ${s.cron}`;

const blankJob = (scriptId?: string): Partial<Job> => ({
  name: '', description: '', script_id: scriptId ?? '', enabled: true,
  targets: { mode: 'all', agents: [], groups: [] },
  schedule: { type: 'interval', every_minutes: 60 },
});

export const Jobs = ({ remote, wazuh, core }: AppDeps) => {
  const status = useAsync(() => remote.status().catch(() => undefined), []);
  const jobsQ = useAsync(() => remote.jobs(), [], { intervalMs: 15000 });
  const scriptsQ = useAsync(() => remote.scripts(), []);
  const runsQ = useAsync(() => remote.runs(undefined, 50), [], { intervalMs: 8000 });
  const [edit, setEdit] = useState<Partial<Job> | null>(null);
  const [del, setDel] = useState<Job | null>(null);
  const [openRun, setOpenRun] = useState<string | null>(null);

  if (status.data && !status.data.available) return <Unavailable reason={status.data.reason} title="Scheduled jobs need the forensics client" />;

  const jobColumns = [
    { field: 'name', name: 'Job', sortable: true, render: (n: string, j: Job) => <EuiButtonEmpty size="xs" onClick={() => setEdit(j)}>{n}</EuiButtonEmpty> },
    { field: 'script_name', name: 'Script', sortable: true },
    { name: 'Targets', render: (j: Job) => <EuiText size="xs">{describeTargets(j.targets)}</EuiText> },
    { name: 'Schedule', render: (j: Job) => <EuiText size="xs">{describeSchedule(j.schedule)}</EuiText> },
    { field: 'enabled', name: 'Enabled', width: '90px', render: (e: boolean) => <EuiHealth color={e ? 'success' : 'subdued'}>{e ? 'on' : 'off'}</EuiHealth> },
    { name: 'Last run', render: (j: Job) => (j.last_run_at ? <><EuiBadge color={runColor(j.last_run_status)}>{j.last_run_status}</EuiBadge> <EuiText size="xs" color="subdued">{fmtTime(j.last_run_at)}</EuiText></> : <EuiText size="xs" color="subdued">—</EuiText>) },
    { field: 'next_run_at', name: 'Next run', render: (t: string) => (t ? fmtTime(t) : '—') },
    {
      name: 'Actions', width: '150px',
      render: (j: Job) => (
        <EuiFlexGroup gutterSize="none" responsive={false}>
          <EuiFlexItem grow={false}><EuiButtonEmpty size="xs" iconType="play" onClick={async () => { try { const r = await remote.runJob(j.id); setOpenRun(r.id); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } }}>Run</EuiButtonEmpty></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButtonEmpty size="xs" color="danger" iconType="trash" onClick={() => setDel(j)}>Delete</EuiButtonEmpty></EuiFlexItem>
        </EuiFlexGroup>
      ),
    },
  ];

  const runColumns = [
    { field: 'job_name', name: 'Job / script', render: (_: any, r: any) => <EuiButtonEmpty size="xs" onClick={() => setOpenRun(r.id)}>{r.job_name || r.script_name}</EuiButtonEmpty> },
    { field: 'trigger', name: 'Trigger', width: '90px', render: (t: string) => <EuiBadge color="hollow">{t}</EuiBadge> },
    { field: 'status', name: 'Status', width: '100px', render: (s: string) => <EuiBadge color={runColor(s)}>{s}</EuiBadge> },
    { name: 'Progress', width: '140px', render: (r: any) => <EuiText size="xs">{r.targets_done}/{r.targets_total}{r.targets_failed ? ` · ${r.targets_failed} failed` : ''}</EuiText> },
    { field: 'started_by', name: 'By', width: '130px' },
    { field: 'started_at', name: 'Started', width: '180px', render: (t: string) => fmtTime(t) },
  ];

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem><EuiText size="s" color="subdued">Run a script on a schedule against agents, groups or the whole fleet. {status.data && !status.data.scheduler ? <EuiBadge color="warning">scheduler off on this node</EuiBadge> : null}</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="plusInCircle" isDisabled={!scriptsQ.data?.length} onClick={() => setEdit(blankJob(scriptsQ.data?.[0]?.id))}>New job</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {!scriptsQ.loading && !scriptsQ.data?.length ? (
        <><EuiCallOut size="s" title="Create a script first" iconType="iInCircle" color="primary"><p>Jobs run a saved script — add one on the Scripts tab.</p></EuiCallOut><EuiSpacer size="m" /></>
      ) : null}
      <ErrorCallout error={jobsQ.error} />
      <EuiInMemoryTable items={jobsQ.data ?? []} loading={jobsQ.loading && !jobsQ.data} columns={jobColumns}
        pagination={{ initialPageSize: 25 }} sorting={{ sort: { field: 'name', direction: 'asc' } }} message={jobsQ.loading ? 'Loading…' : 'No jobs yet.'} />

      <EuiSpacer size="l" />
      <EuiTitle size="s"><h3>Recent runs</h3></EuiTitle>
      <EuiSpacer size="s" />
      <EuiInMemoryTable items={runsQ.data ?? []} loading={runsQ.loading && !runsQ.data} columns={runColumns}
        pagination={{ initialPageSize: 10 }} message="No runs yet." />

      {edit ? (
        <JobEditor job={edit} scripts={scriptsQ.data ?? []} wazuh={wazuh}
          onClose={() => setEdit(null)}
          onSave={async (j) => { try { await remote.saveJob(j); core.notifications.toasts.addSuccess('Saved'); setEdit(null); jobsQ.reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } }} />
      ) : null}
      {del ? (
        <EuiConfirmModal title={`Delete job "${del.name}"?`} onCancel={() => setDel(null)} buttonColor="danger" confirmButtonText="Delete" cancelButtonText="Cancel"
          onConfirm={async () => { await remote.deleteJob(del.id); setDel(null); jobsQ.reload(); }}>
          <p>The schedule stops. Run history is kept.</p>
        </EuiConfirmModal>
      ) : null}
      {openRun ? <RunFlyout runId={openRun} remote={remote} onClose={() => { setOpenRun(null); runsQ.reload(); jobsQ.reload(); }} /> : null}
    </>
  );
};

const JobEditor = ({ job, scripts, wazuh, onClose, onSave }: { job: Partial<Job>; scripts: Script[]; wazuh: AppDeps['wazuh']; onClose: () => void; onSave: (j: Partial<Job>) => void }) => {
  const [j, setJ] = useState<Partial<Job>>(job);
  const agentsQ = useAsync(() => wazuh.agents({ limit: 1000 }), []);
  const groupsQ = useAsync(() => wazuh.groups(), []);
  const sched = j.schedule as JobSchedule;
  const setSched = (s: Partial<JobSchedule>) => setJ({ ...j, schedule: { ...sched, ...s } });
  const valid = Boolean(j.name && j.script_id &&
    (sched.type !== 'once' || sched.at) && (sched.type !== 'interval' || sched.every_minutes) && (sched.type !== 'cron' || sched.cron));

  return (
    <EuiFlyout onClose={onClose} size="m" ownFocus>
      <EuiFlyoutHeader hasBorder><EuiTitle size="m"><h2>{j.id ? 'Edit job' : 'New job'}</h2></EuiTitle></EuiFlyoutHeader>
      <EuiFlyoutBody>
        <EuiForm component="form">
          <EuiFormRow label="Name" fullWidth><EuiFieldText fullWidth value={j.name} onChange={(e) => setJ({ ...j, name: e.target.value })} /></EuiFormRow>
          <EuiFormRow label="Description" fullWidth><EuiFieldText fullWidth value={j.description} onChange={(e) => setJ({ ...j, description: e.target.value })} /></EuiFormRow>
          <EuiFormRow label="Script" fullWidth>
            <EuiSelect fullWidth options={scripts.map((s) => ({ value: s.id, text: `${s.name} (${s.shell}, ${s.os})` }))}
              value={j.script_id} onChange={(e) => setJ({ ...j, script_id: e.target.value })} hasNoInitialSelection={!j.script_id} />
          </EuiFormRow>
          <Sp size="m" />
          <EuiTitle size="xs"><h4>Targets</h4></EuiTitle>
          <Sp size="s" />
          {agentsQ.loading || groupsQ.loading ? <Loading /> : (
            <TargetPicker value={j.targets as JobTargets} onChange={(t) => setJ({ ...j, targets: t })} agents={agentsQ.data?.items ?? []} groups={groupsQ.data ?? []} />
          )}
          <Sp size="m" />
          <EuiTitle size="xs"><h4>Schedule</h4></EuiTitle>
          <Sp size="s" />
          <EuiFormRow label="Type">
            <EuiSelect
              options={[{ value: 'manual', text: 'Manual only' }, { value: 'interval', text: 'Every N minutes' }, { value: 'cron', text: 'Cron expression' }, { value: 'once', text: 'Once at a time' }]}
              value={sched.type} onChange={(e) => setSched({ type: e.target.value as JobSchedule['type'] })} />
          </EuiFormRow>
          {sched.type === 'interval' ? (
            <EuiFormRow label="Every (minutes)"><EuiFieldNumber min={1} max={44640} value={sched.every_minutes ?? 60} onChange={(e) => setSched({ every_minutes: Number(e.target.value) })} /></EuiFormRow>
          ) : sched.type === 'cron' ? (
            <EuiFormRow label="Cron (min hour dom mon dow)" helpText="Server local time. e.g. 0 2 * * * = 02:00 daily.">
              <EuiFieldText value={sched.cron ?? ''} onChange={(e) => setSched({ cron: e.target.value })} placeholder="0 2 * * *" />
            </EuiFormRow>
          ) : sched.type === 'once' ? (
            <EuiFormRow label="At" helpText="Local time.">
              <EuiFieldText type="datetime-local" value={sched.at?.slice(0, 16) ?? ''} onChange={(e) => setSched({ at: e.target.value ? new Date(e.target.value).toISOString() : undefined })} />
            </EuiFormRow>
          ) : null}
          <Sp size="m" />
          <EuiFormRow><EuiSwitch label="Enabled" checked={Boolean(j.enabled)} onChange={(e) => setJ({ ...j, enabled: e.target.checked })} /></EuiFormRow>
        </EuiForm>
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="flexEnd" gutterSize="s">
          <EuiFlexItem grow={false}><EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton fill isDisabled={!valid} onClick={() => onSave(j)}>Save</EuiButton></EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};
