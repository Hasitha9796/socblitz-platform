import React, { useState } from 'react';
import {
  EuiInMemoryTable, EuiButton, EuiButtonEmpty, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiBadge, EuiText,
  EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiFlyoutFooter, EuiTitle, EuiForm, EuiFormRow, EuiFieldText,
  EuiTextArea, EuiSelect, EuiFieldNumber, EuiConfirmModal, EuiCodeBlock, EuiModal, EuiModalHeader, EuiModalHeaderTitle,
  EuiModalBody, EuiModalFooter,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, fmtTime, Unavailable, OsLabel } from './common';
import { TargetPicker, describeTargets } from './target_picker';
import { RunFlyout } from './run_flyout';
import type { Script, JobTargets, Shell, TargetOs } from '../../common';
import { SHELLS } from '../../common';

const OS_OPTS = [
  { value: 'any', text: 'Any OS' },
  { value: 'linux', text: 'Linux' },
  { value: 'windows', text: 'Windows' },
  { value: 'darwin', text: 'macOS' },
];
const blank = (): Partial<Script> => ({ name: '', description: '', shell: 'auto', os: 'any', content: '', timeout_seconds: 300 });

export const Scripts = ({ remote, wazuh, core }: AppDeps) => {
  const status = useAsync(() => remote.status().catch(() => undefined), []);
  const { data, error, loading, reload } = useAsync(() => remote.scripts(), []);
  const [edit, setEdit] = useState<Partial<Script> | null>(null);
  const [del, setDel] = useState<Script | null>(null);
  const [runFor, setRunFor] = useState<Script | null>(null);
  const [openRun, setOpenRun] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (status.data && !status.data.available) return <Unavailable reason={status.data.reason} title="Scripts need the forensics client" />;

  const save = async () => {
    if (!edit?.name || edit.content === undefined) return;
    setBusy(true);
    try {
      await remote.saveScript(edit);
      core.notifications.toasts.addSuccess(`Saved "${edit.name}"`);
      setEdit(null);
      reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
    }
  };

  const columns = [
    { field: 'name', name: 'Name', sortable: true, render: (n: string, s: Script) => <EuiButtonEmpty size="xs" onClick={() => setEdit(s)}>{n}</EuiButtonEmpty> },
    { field: 'description', name: 'Description', truncateText: true },
    { field: 'shell', name: 'Shell', width: '110px', sortable: true, render: (s: string) => <EuiBadge color="hollow">{s}</EuiBadge> },
    { field: 'os', name: 'OS', width: '100px', sortable: true, render: (o: string) => OsLabel(o) },
    { field: 'updated_at', name: 'Updated', width: '180px', sortable: true, render: (t: string) => fmtTime(t) },
    {
      name: 'Actions', width: '170px',
      render: (s: Script) => (
        <EuiFlexGroup gutterSize="none" responsive={false}>
          <EuiFlexItem grow={false}><EuiButtonEmpty size="xs" iconType="play" onClick={() => setRunFor(s)}>Run now</EuiButtonEmpty></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButtonEmpty size="xs" color="danger" iconType="trash" onClick={() => setDel(s)}>Delete</EuiButtonEmpty></EuiFlexItem>
        </EuiFlexGroup>
      ),
    },
  ];

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem><EuiText size="s" color="subdued">A library of commands and scripts you can run on demand or from a scheduled job. Each run happens as SYSTEM/root on the endpoint through its forensics client; every run is recorded.</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="plusInCircle" onClick={() => setEdit(blank())}>New script</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <ErrorCallout error={error} />
      <EuiInMemoryTable
        items={data ?? []}
        loading={loading && !data}
        columns={columns}
        search={{ box: { incremental: true, placeholder: 'Search scripts…' } }}
        pagination={{ initialPageSize: 25 }}
        sorting={{ sort: { field: 'name', direction: 'asc' } }}
        message={loading ? 'Loading…' : 'No scripts yet — create one to get started.'}
      />

      {edit ? (
        <EuiFlyout onClose={() => setEdit(null)} size="m" ownFocus>
          <EuiFlyoutHeader hasBorder><EuiTitle size="m"><h2>{edit.id ? 'Edit script' : 'New script'}</h2></EuiTitle></EuiFlyoutHeader>
          <EuiFlyoutBody>
            <EuiForm component="form">
              <EuiFormRow label="Name" fullWidth><EuiFieldText fullWidth value={edit.name} onChange={(e) => setEdit({ ...edit, name: e.target.value })} /></EuiFormRow>
              <EuiFormRow label="Description" fullWidth><EuiFieldText fullWidth value={edit.description} onChange={(e) => setEdit({ ...edit, description: e.target.value })} /></EuiFormRow>
              <EuiFlexGroup>
                <EuiFlexItem>
                  <EuiFormRow label="Interpreter">
                    <EuiSelect options={SHELLS.map((s) => ({ value: s, text: s }))} value={edit.shell} onChange={(e) => setEdit({ ...edit, shell: e.target.value as Shell })} />
                  </EuiFormRow>
                </EuiFlexItem>
                <EuiFlexItem>
                  <EuiFormRow label="Target OS" helpText="Endpoints of other OSes are skipped.">
                    <EuiSelect options={OS_OPTS} value={edit.os} onChange={(e) => setEdit({ ...edit, os: e.target.value as TargetOs })} />
                  </EuiFormRow>
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiFormRow label="Timeout (s)"><EuiFieldNumber value={edit.timeout_seconds} min={10} max={3600} onChange={(e) => setEdit({ ...edit, timeout_seconds: Number(e.target.value) })} style={{ width: 110 }} /></EuiFormRow>
                </EuiFlexItem>
              </EuiFlexGroup>
              <EuiFormRow label="Script" fullWidth helpText={`"auto" picks PowerShell on Windows, bash elsewhere.`}>
                <EuiTextArea fullWidth rows={16} style={{ fontFamily: 'monospace' }} value={edit.content} onChange={(e) => setEdit({ ...edit, content: e.target.value })} />
              </EuiFormRow>
            </EuiForm>
          </EuiFlyoutBody>
          <EuiFlyoutFooter>
            <EuiFlexGroup justifyContent="flexEnd" gutterSize="s">
              <EuiFlexItem grow={false}><EuiButtonEmpty onClick={() => setEdit(null)}>Cancel</EuiButtonEmpty></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiButton fill onClick={save} isLoading={busy} isDisabled={!edit.name || !edit.content}>Save</EuiButton></EuiFlexItem>
            </EuiFlexGroup>
          </EuiFlyoutFooter>
        </EuiFlyout>
      ) : null}

      {runFor ? (
        <RunNowModal
          script={runFor}
          wazuh={wazuh}
          onClose={() => setRunFor(null)}
          onRun={async (targets) => {
            try {
              const run = await remote.runScript(runFor.id, targets);
              setRunFor(null);
              setOpenRun(run.id);
            } catch (e: any) {
              core.notifications.toasts.addDanger(e.message);
            }
          }}
        />
      ) : null}

      {del ? (
        <EuiConfirmModal title={`Delete "${del.name}"?`} onCancel={() => setDel(null)} buttonColor="danger" confirmButtonText="Delete" cancelButtonText="Cancel"
          onConfirm={async () => { await remote.deleteScript(del.id); setDel(null); reload(); }}>
          <p>Jobs that reference this script will stop running. Past run history is kept.</p>
        </EuiConfirmModal>
      ) : null}

      {openRun ? <RunFlyout runId={openRun} remote={remote} onClose={() => setOpenRun(null)} /> : null}
    </>
  );
};

const RunNowModal = ({ script, wazuh, onClose, onRun }: { script: Script; wazuh: AppDeps['wazuh']; onClose: () => void; onRun: (t: JobTargets) => void }) => {
  const agentsQ = useAsync(() => wazuh.agents({ limit: 1000 }), []);
  const groupsQ = useAsync(() => wazuh.groups(), []);
  const [targets, setTargets] = useState<JobTargets>({ mode: 'agents', agents: [], groups: [] });
  const empty = targets.mode === 'agents' ? !targets.agents.length : targets.mode === 'groups' ? !targets.groups.length : false;
  return (
    <EuiModal onClose={onClose} style={{ width: 620 }}>
      <EuiModalHeader><EuiModalHeaderTitle>Run "{script.name}" now</EuiModalHeaderTitle></EuiModalHeader>
      <EuiModalBody>
        <EuiText size="s" color="subdued">{script.shell} · {OsLabel(script.os)} · timeout {script.timeout_seconds}s</EuiText>
        <EuiSpacer size="m" />
        {agentsQ.loading || groupsQ.loading ? <Loading /> : (
          <TargetPicker value={targets} onChange={setTargets} agents={agentsQ.data?.items ?? []} groups={groupsQ.data ?? []} />
        )}
      </EuiModalBody>
      <EuiModalFooter>
        <EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty>
        <EuiButton fill iconType="play" isDisabled={empty} onClick={() => onRun(targets)}>Run on {describeTargets(targets)}</EuiButton>
      </EuiModalFooter>
    </EuiModal>
  );
};
