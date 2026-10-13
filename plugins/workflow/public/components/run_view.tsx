import React, { useEffect, useState } from 'react';
import {
  EuiPanel, EuiFlexGroup, EuiFlexItem, EuiText, EuiTitle, EuiSpacer, EuiBadge, EuiButton, EuiTextArea, EuiCallOut, EuiAccordion, EuiCodeBlock, EuiLink,
  EuiDescriptionList, EuiButtonEmpty, EuiIcon, EuiToolTip,
} from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import { Run, RUN_FINAL, STEP_SPEC } from '../../common';
import type { WorkflowApi } from '../services/api';
import { Flow } from './flow';
import { caseUrl, duration, ErrorCallout, fmtTs, ModeBadge, RunStatusBadge, StepStatusHealth, until } from './common';

export const ApprovalPanel = ({ run, api, canWrite, onDone }: { run: Run; api: WorkflowApi; canWrite: boolean; onDone: (r?: Run) => void }) => {
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState<'approve' | 'reject'>();
  const [error, setError] = useState<string>();
  if (!run.pending) return null;
  const act = async (kind: 'approve' | 'reject') => {
    setBusy(kind);
    setError(undefined);
    try { onDone(await (kind === 'approve' ? api.approve(run.id, comment) : api.reject(run.id, comment))); } catch (e: any) { setError(e.message); } finally { setBusy(undefined); }
  };
  return (
    <EuiCallOut color="warning" iconType="clock" title={<span>Approval needed — {run.workflow_name}</span>}>
      <EuiText size="s"><p style={{ fontSize: 15 }}><strong>{run.pending.message}</strong></p></EuiText>
      <EuiText size="xs" color="subdued">
        <p>Requested {fmtTs(run.pending.requested_at)} · times out {until(run.pending.expires_at)} → <strong>{run.pending.on_timeout === 'approve' ? 'proceeds automatically' : 'treated as rejected'}</strong> · containment mode <ModeBadge mode={run.containment} /></p>
      </EuiText>
      {canWrite ? (
        <>
          <EuiTextArea compressed rows={2} fullWidth placeholder="Comment (optional, recorded on the run and the case)" value={comment} onChange={(e) => setComment(e.target.value)} />
          <EuiSpacer size="s" />
          <EuiFlexGroup gutterSize="s" responsive={false}>
            <EuiFlexItem grow={false}><EuiButton size="s" fill color="success" iconType="check" isLoading={busy === 'approve'} isDisabled={!!busy} onClick={() => act('approve')}>Approve</EuiButton></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" color="danger" iconType="cross" isLoading={busy === 'reject'} isDisabled={!!busy} onClick={() => act('reject')}>Reject</EuiButton></EuiFlexItem>
          </EuiFlexGroup>
        </>
      ) : <EuiText size="s" color="subdued"><p>You have read-only access; an analyst with write access must decide.</p></EuiText>}
      <ErrorCallout error={error} />
    </EuiCallOut>
  );
};

/** Poll a run until it reaches a final state (or waits for a human). */
export function useLiveRun(api: WorkflowApi, runId?: string, initial?: Run) {
  const [run, setRun] = useState<Run | undefined>(initial);
  const [error, setError] = useState<string>();
  useEffect(() => {
    if (!runId) return;
    let stop = false;
    let t: any;
    const load = async () => {
      try {
        const r = await api.run(runId);
        if (stop) return;
        setRun(r);
        setError(undefined);
        const final = RUN_FINAL.includes(r.status);
        t = setTimeout(load, final ? 15000 : r.status === 'running' ? 1200 : 4000);
      } catch (e: any) {
        if (!stop) { setError(e.message); t = setTimeout(load, 5000); }
      }
    };
    load();
    return () => { stop = true; clearTimeout(t); };
  }, [api, runId]);
  return { run, setRun, error };
}

export const RunView = ({ run, api, core, canWrite, onChange, compact }: { run: Run; api: WorkflowApi; core: CoreStart; canWrite: boolean; onChange: (r?: Run) => void; compact?: boolean }) => {
  const [cancelling, setCancelling] = useState(false);
  const live = run.containment === 'live';
  return (
    <>
      <EuiPanel hasBorder paddingSize="m">
        <EuiFlexGroup alignItems="center" gutterSize="m" wrap>
          <EuiFlexItem grow={false}><RunStatusBadge status={run.status} /></EuiFlexItem>
          <EuiFlexItem grow={false}><ModeBadge mode={run.containment} /></EuiFlexItem>
          {run.trigger.kind !== 'alert' && <EuiFlexItem grow={false}><EuiBadge color="hollow">{run.trigger.kind === 'test' ? 'test run' : 'manual run'}</EuiBadge></EuiFlexItem>}
          {run.outcome && <EuiFlexItem grow={false}><EuiBadge color={run.outcome === 'contained' ? 'danger' : 'default'}>outcome: {run.outcome}</EuiBadge></EuiFlexItem>}
          <EuiFlexItem grow={false}><EuiText size="s" color="subdued">started {fmtTs(run.started_at)} · {duration(run.started_at, run.finished_at)}{run.contained_at ? ` · contained after ${duration(run.started_at, run.contained_at)}` : ''}</EuiText></EuiFlexItem>
          <EuiFlexItem />
          {run.case?.id && (
            <EuiFlexItem grow={false}><EuiLink href={caseUrl(core, run.case.id)} target="_blank"><EuiIcon type="documents" /> Case {run.case.case_number ?? run.case.id}</EuiLink></EuiFlexItem>
          )}
          {canWrite && !RUN_FINAL.includes(run.status) && (
            <EuiFlexItem grow={false}><EuiButtonEmpty size="s" color="danger" iconType="stop" isLoading={cancelling} onClick={async () => { setCancelling(true); try { onChange(await api.cancel(run.id)); } finally { setCancelling(false); } }}>Cancel run</EuiButtonEmpty></EuiFlexItem>
          )}
        </EuiFlexGroup>
        <EuiSpacer size="s" />
        <EuiDescriptionList compressed type="column" listItems={[
          { title: 'Trigger', description: run.trigger.rule_id ? `Rule ${run.trigger.rule_id} (level ${run.trigger.level}) — ${run.trigger.rule_description ?? ''}` : 'Manual input' },
          { title: 'Agent', description: run.trigger.agent ?? '—' },
          { title: 'Containment', description: live ? `${run.actions_live} executed` : `${run.actions_simulated} simulated (nothing executed)` },
          { title: 'Started by', description: run.trigger.started_by },
        ]} />
        {run.error && <><EuiSpacer size="s" /><EuiCallOut size="s" color="danger" iconType="alert" title={run.error} /></>}
      </EuiPanel>
      <EuiSpacer size="m" />
      {run.status === 'awaiting_approval' && <><ApprovalPanel run={run} api={api} canWrite={canWrite} onDone={onChange} /><EuiSpacer size="m" /></>}
      <EuiFlexGroup gutterSize="l" alignItems="flexStart" wrap={compact}>
        <EuiFlexItem grow={compact ? false : 5} style={{ minWidth: 360, width: compact ? '100%' : undefined }}>
          <EuiPanel hasBorder paddingSize="s">
            <EuiTitle size="xxs"><h3>Flow</h3></EuiTitle>
            <Flow steps={run.steps_snapshot ?? []} mode="run" results={run.results} activeId={run.pending?.step_id} />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={compact ? false : 4} style={{ minWidth: 320, width: compact ? '100%' : undefined }}>
          <EuiPanel hasBorder paddingSize="s">
            <EuiTitle size="xxs"><h3>Step log</h3></EuiTitle>
            <EuiSpacer size="s" />
            {!run.results.length && <EuiText size="s" color="subdued"><p>No steps executed yet.</p></EuiText>}
            {run.results.map((r, i) => (
              <EuiAccordion
                key={r.step_id}
                id={`res-${run.id}-${r.step_id}`}
                paddingSize="s"
                buttonContent={
                  <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
                    <EuiFlexItem grow={false} style={{ width: 22 }}><EuiText size="xs" color="subdued">{i + 1}.</EuiText></EuiFlexItem>
                    <EuiFlexItem grow={false}><EuiIcon type={STEP_SPEC[r.type]?.icon ?? 'dot'} /></EuiFlexItem>
                    <EuiFlexItem grow={false}><EuiText size="s"><strong>{r.name}</strong></EuiText></EuiFlexItem>
                    <EuiFlexItem grow={false}><StepStatusHealth status={r.status} /></EuiFlexItem>
                  </EuiFlexGroup>
                }
                extraAction={<EuiToolTip content={fmtTs(r.started_at)}><EuiText size="xs" color="subdued">{duration(r.started_at, r.finished_at)}</EuiText></EuiToolTip>}
              >
                <EuiText size="s"><p>{r.summary}</p></EuiText>
                {r.error && r.error !== r.summary && <EuiText size="xs" color="danger"><p>{r.error}</p></EuiText>}
                {r.output && Object.keys(r.output).length > 0 && <EuiCodeBlock language="json" fontSize="s" paddingSize="s" isCopyable overflowHeight={240}>{JSON.stringify(r.output, null, 2)}</EuiCodeBlock>}
              </EuiAccordion>
            ))}
          </EuiPanel>
          {!compact && run.alert && (
            <>
              <EuiSpacer size="m" />
              <EuiPanel hasBorder paddingSize="s">
                <EuiAccordion id={`alert-${run.id}`} buttonContent={<EuiText size="s"><strong>Triggering alert</strong></EuiText>} paddingSize="s">
                  <EuiCodeBlock language="json" fontSize="s" paddingSize="s" isCopyable overflowHeight={420}>{JSON.stringify(run.alert, null, 2)}</EuiCodeBlock>
                </EuiAccordion>
              </EuiPanel>
            </>
          )}
        </EuiFlexItem>
      </EuiFlexGroup>
    </>
  );
};
