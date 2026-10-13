import React from 'react';
import {
  EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiTitle, EuiSpacer, EuiBadge, EuiHealth, EuiProgress, EuiText,
  EuiBasicTable, EuiButton, EuiCodeBlock, EuiAccordion, EuiFlexGroup, EuiFlexItem, EuiButtonEmpty,
} from '@elastic/eui';
import type { RemoteApi } from '../services/remote_api';
import type { JobRun, RunTarget } from '../../common';
import { useAsync, fmtTime } from './common';

const stateColor = (s: string) => (s === 'success' ? 'success' : s === 'failed' ? 'danger' : s === 'skipped' ? 'subdued' : s === 'running' ? 'warning' : 'default');
const runColor = (s: string) => (s === 'success' ? 'success' : s === 'failed' ? 'danger' : s === 'partial' ? 'warning' : s === 'cancelled' ? 'subdued' : 'primary');

/** Live view of one run: polls while it is still running. */
export const RunFlyout = ({ runId, remote, onClose }: { runId: string; remote: RemoteApi; onClose: () => void }) => {
  const { data: run, reload } = useAsync(() => remote.run(runId), [runId], { intervalMs: 3000 });
  const active = run?.status === 'running';

  return (
    <EuiFlyout onClose={onClose} size="l" ownFocus>
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="m"><h2>{run?.job_name || run?.script_name || 'Run'}</h2></EuiTitle>
        <EuiSpacer size="s" />
        {run ? (
          <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} wrap>
            <EuiFlexItem grow={false}><EuiBadge color={runColor(run.status)}>{run.status}</EuiBadge></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">script: {run.script_name} ({run.shell})</EuiText></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">by {run.started_by} · {fmtTime(run.started_at)}</EuiText></EuiFlexItem>
            {active ? <EuiFlexItem grow={false}><EuiButtonEmpty size="xs" color="danger" iconType="cross" onClick={() => remote.cancelRun(run.id).then(reload)}>Cancel</EuiButtonEmpty></EuiFlexItem> : null}
          </EuiFlexGroup>
        ) : null}
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        {run ? (
          <>
            <EuiProgress value={run.targets_done} max={Math.max(1, run.targets_total)} size="s"
              color={run.targets_failed ? 'warning' : 'success'} label={`${run.targets_done} / ${run.targets_total} done`} valueText />
            <EuiSpacer size="m" />
            {run.targets.map((t) => <TargetRow key={t.agent_id || t.hostname} t={t} />)}
          </>
        ) : (
          <EuiText>Loading…</EuiText>
        )}
      </EuiFlyoutBody>
    </EuiFlyout>
  );
};

const TargetRow = ({ t }: { t: RunTarget }) => {
  const out = [t.stdout, t.stderr ? `--- stderr ---\n${t.stderr}` : '', t.error ? `--- error ---\n${t.error}` : ''].filter(Boolean).join('\n');
  return (
    <EuiAccordion
      id={`t-${t.agent_id || t.hostname}`}
      buttonContent={
        <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
          <EuiFlexItem grow={false}><EuiHealth color={stateColor(t.state) as any}>{t.state}</EuiHealth></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiText size="s"><strong>{t.hostname}</strong></EuiText></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">{t.os}{t.return_code !== undefined ? ` · exit ${t.return_code}` : ''}</EuiText></EuiFlexItem>
        </EuiFlexGroup>
      }
      paddingSize="s"
    >
      {out ? <EuiCodeBlock language="bash" fontSize="s" paddingSize="s" isCopyable overflowHeight={300} whiteSpace="pre">{out}</EuiCodeBlock>
        : <EuiText size="xs" color="subdued">No output.</EuiText>}
    </EuiAccordion>
  );
};
