import React, { useEffect, useMemo, useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiFlexGroup, EuiFlexItem, EuiPanel, EuiFieldText, EuiTextArea, EuiFormRow, EuiSwitch, EuiButton, EuiButtonEmpty, EuiButtonGroup, EuiCallOut, EuiSpacer, EuiText,
  EuiTitle, EuiConfirmModal, EuiFieldNumber, EuiAccordion, EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiBasicTable, EuiBadge, EuiToolTip, EuiEmptyPrompt, EuiIcon,
} from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import { AlertSample, ContainmentMode, Run, Step, validateWorkflow, Workflow, WorkflowInput } from '../../common';
import type { WorkflowApi } from '../services/api';
import { Flow, ops } from './flow';
import { StepFlyout, TriggerFlyout } from './step_form';
import { RunView, useLiveRun } from './run_view';
import { ago, ErrorCallout, Loading, ModeBadge } from './common';

const BLANK: WorkflowInput = {
  name: 'New workflow', description: '', enabled: false, containment: 'simulate', manual_minutes: 15, tags: [],
  trigger: { rule_ids: [], groups: [], min_level: 10, query: '', throttle_key: '{{alert.data.srcip}}', throttle_min: 60 },
  steps: [],
};
const toInput = (w: Workflow | WorkflowInput): WorkflowInput => ({
  name: w.name, description: w.description, enabled: w.enabled, containment: w.containment, manual_minutes: w.manual_minutes, tags: w.tags ?? [], template_id: w.template_id, trigger: w.trigger, steps: w.steps,
});

const TestFlyout = ({ api, core, canWrite, workflowId, draft, onClose, onSample }: {
  api: WorkflowApi; core: CoreStart; canWrite: boolean; workflowId?: string; draft: WorkflowInput; onClose: () => void; onSample: (a?: Record<string, any>) => void;
}) => {
  const [samples, setSamples] = useState<AlertSample[]>();
  const [error, setError] = useState<string>();
  const [picked, setPicked] = useState<AlertSample>();
  const [started, setStarted] = useState<Run>();
  const [busy, setBusy] = useState<'test' | 'run'>();
  const live = useLiveRun(api, started?.id, started);
  useEffect(() => {
    api.samples(draft.trigger, 25).then((s) => { setSamples(s); if (s[0]) { setPicked(s[0]); onSample(s[0].source); } }).catch((e) => setError(e.message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const start = async (kind: 'test' | 'run') => {
    if (!picked) return;
    setBusy(kind);
    setError(undefined);
    try {
      const ref = { alert_index: picked._index, alert_id: picked._id };
      setStarted(kind === 'test' ? await api.test(workflowId, draft, ref) : await api.runNow(workflowId!, ref));
    } catch (e: any) { setError(e.message); } finally { setBusy(undefined); }
  };
  return (
    <EuiFlyout onClose={onClose} size="l" ownFocus aria-labelledby="testTitle">
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="s"><h2 id="testTitle">Test “{draft.name}”</h2></EuiTitle>
        <EuiText size="s" color="subdued"><p>Pick a real alert that matches the trigger and replay the workflow on it. A <strong>test</strong> always runs in SIMULATE mode with the editor's current (unsaved) steps: enrichments run for real, cases and notifications are created for real, containment is only described.</p></EuiText>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <ErrorCallout error={error} />
        {!started && (
          <>
            {!samples ? <Loading text="Finding matching alerts (last 30 days)…" /> : !samples.length ? (
              <EuiEmptyPrompt iconType="bell" title={<h3>No alert matched this trigger in the last 30 days</h3>} body={<p>Widen the trigger, or generate one (e.g. <code>sudo ./phishguard-sim.sh phish</code> for the phishing template).</p>} />
            ) : (
              <EuiBasicTable
                items={samples}
                rowProps={(s: AlertSample) => ({ onClick: () => { setPicked(s); onSample(s.source); }, style: { cursor: 'pointer', background: picked?._id === s._id ? 'rgba(96,146,192,0.15)' : undefined } })}
                columns={[
                  { name: '', width: '28px', render: (s: AlertSample) => (picked?._id === s._id ? <EuiIcon type="checkInCircleFilled" color="primary" /> : null) },
                  { field: 'timestamp', name: 'When', width: '90px', render: (t: string) => ago(t) },
                  { field: 'rule_id', name: 'Rule', width: '80px' },
                  { field: 'level', name: 'Lvl', width: '50px' },
                  { field: 'description', name: 'Description', truncateText: true },
                  { field: 'agent', name: 'Agent', width: '120px', truncateText: true },
                  { field: 'srcip', name: 'Source IP', width: '130px' },
                ]}
              />
            )}
            <EuiSpacer />
            <EuiFlexGroup gutterSize="s">
              <EuiFlexItem grow={false}><EuiButton fill iconType="play" isDisabled={!picked || !canWrite} isLoading={busy === 'test'} onClick={() => start('test')}>Test on this alert (simulate)</EuiButton></EuiFlexItem>
              {workflowId && (
                <EuiFlexItem grow={false}>
                  <EuiToolTip content={`Runs the SAVED workflow in its own mode (${draft.containment.toUpperCase()}). Use it to respond to an alert by hand.`}>
                    <EuiButton color={draft.containment === 'live' ? 'danger' : 'primary'} iconType="bolt" isDisabled={!picked || !canWrite} isLoading={busy === 'run'} onClick={() => start('run')}>Run saved workflow on it</EuiButton>
                  </EuiToolTip>
                </EuiFlexItem>
              )}
            </EuiFlexGroup>
          </>
        )}
        {started && (
          <>
            <EuiButtonEmpty iconType="arrowLeft" size="s" onClick={() => setStarted(undefined)}>Pick another alert</EuiButtonEmpty>
            <EuiSpacer size="s" />
            {live.run ? <RunView run={live.run} api={api} core={core} canWrite={canWrite} onChange={(r) => r && live.setRun(r)} compact /> : <Loading />}
          </>
        )}
      </EuiFlyoutBody>
    </EuiFlyout>
  );
};

export const EditorPage = ({ api, core, id, canWrite }: { api: WorkflowApi; core: CoreStart; id: string; canWrite: boolean }) => {
  const history = useHistory();
  const isNew = id === 'new';
  const [saved, setSaved] = useState<Workflow>();
  const [draft, setDraft] = useState<WorkflowInput>();
  const [error, setError] = useState<string>();
  const [saving, setSaving] = useState(false);
  const [selected, setSelected] = useState<Step>();
  const [editTrigger, setEditTrigger] = useState(false);
  const [confirmLive, setConfirmLive] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [testing, setTesting] = useState(false);
  const [sample, setSample] = useState<Record<string, any>>();

  useEffect(() => {
    if (isNew) { setDraft({ ...BLANK }); return; }
    api.workflow(id).then((w) => { setSaved(w); setDraft(toInput(w)); }).catch((e) => setError(e.message));
  }, [api, id, isNew]);

  const errors = useMemo(() => (draft ? validateWorkflow(draft) : []), [draft]);
  const dirty = !!draft && (isNew || JSON.stringify(toInput(saved ?? (BLANK as any))) !== JSON.stringify(draft));

  if (error && !draft) return <ErrorCallout error={error} />;
  if (!draft) return <Loading />;

  const set = (patch: Partial<WorkflowInput>) => setDraft({ ...draft, ...patch });
  const save = async (override?: Partial<WorkflowInput>) => {
    const body = { ...draft, ...(override ?? {}) };
    setSaving(true);
    setError(undefined);
    try {
      const w = isNew ? await api.create(body) : await api.update(id, body);
      setSaved(w);
      setDraft(toInput(w));
      if (isNew) history.replace(`/workflows/${w.id}`);
      core.notifications.toasts.addSuccess(`Saved "${w.name}" (v${w.version})`);
    } catch (e: any) { setError(e.message); } finally { setSaving(false); }
  };
  const setMode = (m: ContainmentMode) => (m === 'live' ? setConfirmLive(true) : set({ containment: 'simulate' }));
  const containSteps = JSON.stringify(draft.steps).split('"type":"contain.').length - 1;

  return (
    <>
      <EuiPanel hasBorder paddingSize="m">
        <EuiFlexGroup alignItems="center" gutterSize="m" wrap>
          <EuiFlexItem style={{ minWidth: 260 }}>
            <EuiFieldText fullWidth value={draft.name} onChange={(e) => set({ name: e.target.value })} aria-label="Workflow name" style={{ fontWeight: 600, fontSize: 16 }} />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiSwitch label="Enabled" checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} disabled={!canWrite} />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonGroup
              legend="Containment mode"
              buttonSize="compressed"
              isDisabled={!canWrite}
              idSelected={draft.containment}
              onChange={(m) => setMode(m as ContainmentMode)}
              options={[{ id: 'simulate', label: 'Simulate', iconType: 'eyeClosed' }, { id: 'live', label: 'Live', iconType: 'bolt' }]}
            />
          </EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton iconType="play" onClick={() => setTesting(true)} isDisabled={errors.length > 0}>Test</EuiButton></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton fill iconType="save" isLoading={saving} isDisabled={!canWrite || !dirty || errors.length > 0} onClick={() => save()}>{dirty ? 'Save' : 'Saved'}</EuiButton></EuiFlexItem>
          {!isNew && canWrite && <EuiFlexItem grow={false}><EuiButtonEmpty color="danger" iconType="trash" onClick={() => setConfirmDelete(true)}>Delete</EuiButtonEmpty></EuiFlexItem>}
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        <EuiFlexGroup gutterSize="s" alignItems="center" wrap responsive={false}>
          <EuiFlexItem grow={false}><ModeBadge mode={draft.containment} /></EuiFlexItem>
          {draft.enabled ? <EuiFlexItem grow={false}><EuiBadge color="success">runs on new alerts</EuiBadge></EuiFlexItem> : <EuiFlexItem grow={false}><EuiBadge color="hollow">disabled — test only</EuiBadge></EuiFlexItem>}
          {saved && <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">v{saved.version} · saved {ago(saved.updated_at)} by {saved.updated_by} · {saved.runs_total ?? 0} runs</EuiText></EuiFlexItem>}
          {dirty && !isNew && <EuiFlexItem grow={false}><EuiBadge color="warning">unsaved changes</EuiBadge></EuiFlexItem>}
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        <EuiAccordion id="wf-details" buttonContent={<EuiText size="s">Description & reporting</EuiText>} paddingSize="s">
          <EuiFlexGroup gutterSize="m" wrap>
            <EuiFlexItem style={{ minWidth: 300 }}><EuiFormRow label="Description" fullWidth><EuiTextArea fullWidth rows={2} value={draft.description} onChange={(e) => set({ description: e.target.value })} /></EuiFormRow></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiFormRow label="Analyst minutes saved per run" helpText="For the time-saved KPI"><EuiFieldNumber min={0} value={draft.manual_minutes} onChange={(e) => set({ manual_minutes: Number(e.target.value) || 0 })} /></EuiFormRow></EuiFlexItem>
          </EuiFlexGroup>
        </EuiAccordion>
      </EuiPanel>
      <EuiSpacer size="m" />
      <ErrorCallout error={error} />
      {errors.length > 0 && <><EuiCallOut size="s" color="warning" iconType="help" title="Fix before saving"><ul>{errors.slice(0, 8).map((e) => <li key={e}>{e}</li>)}</ul></EuiCallOut><EuiSpacer size="m" /></>}
      {draft.containment === 'live' && containSteps > 0 && (
        <><EuiCallOut size="s" color="danger" iconType="bolt" title={`LIVE: ${containSteps} containment step(s) will act on real endpoints${draft.enabled ? ' as soon as a matching alert arrives' : ' once enabled'}.`} /><EuiSpacer size="m" /></>
      )}
      <EuiFlexGroup gutterSize="l" alignItems="flexStart" wrap>
        <EuiFlexItem grow={3} style={{ minWidth: 420 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiText size="xs" color="subdued"><p>Click a card to edit it, <EuiIcon type="plusInCircleFilled" size="s" /> to add a step. Branches run side by side; each step can use the outputs of the steps above it.</p></EuiText>
            <Flow
              steps={draft.steps}
              mode={canWrite ? 'edit' : 'view'}
              trigger={draft.trigger}
              onTriggerClick={() => setEditTrigger(true)}
              triggerSelected={editTrigger}
              selectedId={selected?.id}
              onSelect={(s) => setSelected(s)}
              onChange={(steps) => set({ steps })}
            />
            {!draft.steps.length && <EuiText size="s" color="subdued" textAlign="center"><p>Start with an enrichment (where is the IP from? how risky is the user?), then decide, then act.</p></EuiText>}
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={1} style={{ minWidth: 260 }}>
          <EuiPanel hasBorder paddingSize="m" color="subdued">
            <EuiTitle size="xxs"><h3>How it runs</h3></EuiTitle>
            <EuiText size="s">
              <ul>
                <li><strong>Trigger</strong>: new alerts are checked every few seconds; the throttle keeps one run per key per window.</li>
                <li><strong>Simulate</strong>: containment is described, not executed — enrichments, cases and notifications are real.</li>
                <li><strong>Approvals</strong> pause the run; decide in the Approvals tab (or the timeout decides).</li>
                <li><strong>Protected</strong> IPs, accounts and agents (Settings) are never contained, in any mode.</li>
                <li>Every run, approval and containment is also a Wazuh alert (rules 100400–100419).</li>
              </ul>
            </EuiText>
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>

      {selected && (
        <StepFlyout
          key={selected.id}
          step={selected}
          steps={draft.steps}
          sample={sample}
          readOnly={!canWrite}
          onClose={() => setSelected(undefined)}
          onSave={(s, oldId) => { set({ steps: ops.replace(draft.steps, s, oldId) }); setSelected(undefined); }}
        />
      )}
      {editTrigger && <TriggerFlyout trigger={draft.trigger} readOnly={!canWrite} onClose={() => setEditTrigger(false)} onSave={(t) => { set({ trigger: t }); setEditTrigger(false); }} />}
      {testing && <TestFlyout api={api} core={core} canWrite={canWrite} workflowId={isNew ? undefined : id} draft={draft} onClose={() => setTesting(false)} onSample={setSample} />}
      {confirmLive && (
        <EuiConfirmModal
          title="Switch to LIVE containment?"
          onCancel={() => setConfirmLive(false)}
          onConfirm={() => { setConfirmLive(false); set({ containment: 'live' }); }}
          cancelButtonText="Keep simulating"
          confirmButtonText="Go live"
          buttonColor="danger"
          defaultFocusedButton="cancel"
        >
          <p>In LIVE mode the {containSteps} containment step(s) in this workflow act on real endpoints: blocking IPs, disabling accounts, isolating hosts.</p>
          <p>Before you do: test it on real alerts in simulate mode, check the protected IPs / accounts / agents in Settings, and make sure approvals sit in front of anything disruptive. The switch is recorded as a Wazuh alert (rule 100410). Save to apply.</p>
        </EuiConfirmModal>
      )}
      {confirmDelete && (
        <EuiConfirmModal title={`Delete "${draft.name}"?`} onCancel={() => setConfirmDelete(false)} buttonColor="danger" confirmButtonText="Delete" cancelButtonText="Cancel"
          onConfirm={async () => { setConfirmDelete(false); try { await api.remove(id); history.push('/workflows'); } catch (e: any) { setError(e.message); } }}>
          <p>Its run history is kept. Runs waiting for approval keep their own copy of the steps and can still be decided.</p>
        </EuiConfirmModal>
      )}
    </>
  );
};
