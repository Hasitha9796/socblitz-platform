import React, { useState } from 'react';
import {
  EuiFlyout, EuiFlyoutHeader, EuiFlyoutBody, EuiTitle, EuiText, EuiSpacer, EuiBasicTable, EuiButton, EuiCodeBlock, EuiFlexGroup, EuiFlexItem, EuiBadge,
  EuiAccordion, EuiCallOut,
} from '@elastic/eui';
import { PatchRun, RunTarget, describeSelection } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, RunStatusBadge, TargetStateHealth, OsIcon, fmtTs, useAsync, RunProgress } from './common';

const TargetRow = ({ t }: { t: RunTarget }) => (
  <EuiAccordion id={`t-${t.agent_id}`} buttonContent={
    <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
      <EuiFlexItem grow={false}><OsIcon os={t.os} /></EuiFlexItem>
      <EuiFlexItem grow={false}><strong>{t.hostname}</strong></EuiFlexItem>
      <EuiFlexItem grow={false}><TargetStateHealth state={t.state} /></EuiFlexItem>
      <EuiFlexItem><EuiText size="s" color="subdued">{t.error ?? t.log?.split('\n')[0] ?? ''}{t.installed?.length ? ` · ${t.installed.length} installed` : ''}{t.failed?.length ? ` · ${t.failed.length} failed` : ''}{t.reboot_required ? ' · reboot required' : ''}{t.rebooted ? ' · rebooting' : ''}</EuiText></EuiFlexItem>
    </EuiFlexGroup>
  } paddingSize="s">
    {t.packages && <EuiText size="xs"><strong>Requested:</strong> {t.packages.length ? t.packages.join(', ') : '(package manager default)'}</EuiText>}
    {!!t.installed?.length && <EuiText size="xs"><strong>Installed:</strong> {t.installed.map((i) => `${i.name}${i.from ? ` ${i.from} →` : ''} ${i.to ?? ''}`).join(', ')}</EuiText>}
    {!!t.failed?.length && <EuiText size="xs" color="danger"><strong>Failed:</strong> {t.failed.join(', ')}</EuiText>}
    {t.log && <><EuiSpacer size="xs" /><EuiCodeBlock language="text" fontSize="s" paddingSize="s" overflowHeight={260} isCopyable>{t.log}</EuiCodeBlock></>}
  </EuiAccordion>
);

export const RunFlyout = ({ api, runId, onClose }: AppDeps & { runId: string; onClose: () => void }) => {
  const { data: run, error, reload } = useAsync(() => api.run(runId), [runId], { intervalMs: 4000 });
  const [cancelling, setCancelling] = useState(false);
  const cancel = async () => { setCancelling(true); try { await api.cancelRun(runId); await reload(); } catch { /* shown by reload */ } finally { setCancelling(false); } };
  return (
    <EuiFlyout onClose={onClose} size="l" ownFocus>
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="m"><h2>{run ? `${run.kind} run${run.job_name ? ` — ${run.job_name}` : ''}` : 'Run'}</h2></EuiTitle>
        {run && <EuiText size="s" color="subdued">
          <RunStatusBadge status={run.status} /> started {fmtTs(run.started_at)} by {run.started_by} ({run.trigger}){run.finished_at ? `, finished ${fmtTs(run.finished_at)}` : ''}
          {run.selection ? ` · ${describeSelection(run.selection)}` : ''}{run.kind === 'patch' ? ` · reboot: ${run.reboot?.replace('_', ' ')}` : ''}
        </EuiText>}
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <ErrorCallout error={error} />
        {!run ? <Loading /> : (
          <>
            <EuiFlexGroup alignItems="center" gutterSize="m">
              <EuiFlexItem grow={false}><RunProgress done={run.targets_done} total={run.targets_total} /></EuiFlexItem>
              <EuiFlexItem><EuiText size="s">{run.targets_total} host(s) · {run.targets_failed} failed · {run.installed_total} update(s) installed</EuiText></EuiFlexItem>
              {run.status === 'running' && <EuiFlexItem grow={false}><EuiButton size="s" color="danger" onClick={cancel} isLoading={cancelling}>Cancel</EuiButton></EuiFlexItem>}
            </EuiFlexGroup>
            <EuiSpacer size="m" />
            {run.targets.map((t) => <TargetRow key={t.agent_id || t.hostname} t={t} />)}
          </>
        )}
      </EuiFlyoutBody>
    </EuiFlyout>
  );
};

/** Compact recent-runs table used by several pages. */
export const RunsTable = ({ runs, onOpen, showJob = true }: { runs: PatchRun[]; onOpen: (id: string) => void; showJob?: boolean }) => (
  runs.length === 0 ? <EuiText size="s" color="subdued">No runs yet.</EuiText> : (
    <EuiBasicTable
      items={runs}
      columns={[
        { field: 'started_at', name: 'Started', width: '170px', render: (v: string) => fmtTs(v) },
        { field: 'kind', name: 'Kind', width: '70px', render: (k: string) => <EuiBadge color="hollow">{k}</EuiBadge> },
        ...(showJob ? [{ field: 'job_name', name: 'Job', render: (v: string, r: PatchRun) => (v ? <span>{v}{r.ring_name ? <> <EuiBadge color="primary">{r.ring_name}</EuiBadge></> : null}</span> : <em>{r.trigger === 'engine' ? 'scheduled fleet scan' : 'ad-hoc'}</em>) }] : []),
        { field: 'selection', name: 'What', render: (s: PatchRun['selection'], r: PatchRun) => (r.kind === 'patch' && s ? describeSelection(s) : r.kind === 'scan' ? 'update scan' : 'reboot') },
        { field: 'status', name: 'Status', width: '90px', render: (s: PatchRun['status']) => <RunStatusBadge status={s} /> },
        { field: 'targets_total', name: 'Hosts', width: '130px', render: (n: number, r: PatchRun) => `${r.targets_done}/${n}${r.targets_failed ? ` (${r.targets_failed} failed)` : ''}` },
        { field: 'installed_total', name: 'Installed', width: '80px', align: 'right' as const, render: (n: number, r: PatchRun) => (r.kind === 'patch' ? n : '—') },
        { field: 'started_by', name: 'By', width: '110px' },
        { name: '', width: '80px', actions: [{ name: 'Open', description: 'Open run', icon: 'inspect', type: 'icon', onClick: (r: PatchRun) => onOpen(r.id) }] },
      ]}
      tableLayout="auto"
    />
  )
);

export const RunStartedCallout = ({ run }: { run?: PatchRun }) => (run ? <EuiCallOut size="s" color="primary" iconType="play" title={`${run.kind} run started on ${run.targets_total} host(s)`} /> : null);
