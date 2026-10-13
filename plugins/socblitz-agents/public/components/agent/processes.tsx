import React, { useState } from 'react';
import {
  EuiInMemoryTable, EuiButton, EuiButtonEmpty, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiConfirmModal, EuiCode,
} from '@elastic/eui';
import type { AgentCtx } from '../agent_detail';
import type { RemoteClient, ProcessEntry } from '../../../common';
import { useAsync, ErrorCallout, humanSize } from '../common';

/** Live process list from the endpoint (SocBlitz.Remote.Pslist), with terminate. */
export const Processes = ({ client, remote, core }: AgentCtx & { client: RemoteClient }) => {
  const { data, error, loading, reload } = useAsync(() => remote.processes(client.client_id), [client.client_id]);
  const [victim, setVictim] = useState<ProcessEntry | null>(null);
  const [busy, setBusy] = useState(false);

  const doKill = async () => {
    if (!victim) return;
    setBusy(true);
    try {
      await remote.kill(client.client_id, victim.pid);
      core.notifications.toasts.addSuccess(`Sent terminate to ${victim.name} (pid ${victim.pid})`);
      setTimeout(reload, 800);
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
      setVictim(null);
    }
  };

  const columns = [
    { field: 'pid', name: 'PID', width: '80px', sortable: true },
    { field: 'ppid', name: 'PPID', width: '80px', sortable: true },
    { field: 'name', name: 'Name', sortable: true },
    { field: 'username', name: 'User', sortable: true, width: '150px', truncateText: true },
    { field: 'memory', name: 'Memory', width: '100px', sortable: true, render: (m: number) => (m ? humanSize(m) : '—') },
    { field: 'cpu_seconds', name: 'CPU (s)', width: '90px', sortable: true, render: (c: number) => (c ? c.toFixed(1) : '—') },
    { field: 'command_line', name: 'Command line', truncateText: true, render: (c: string, p: ProcessEntry) => c || p.exe || '—' },
    {
      name: 'Actions', width: '90px',
      render: (p: ProcessEntry) => <EuiButtonEmpty size="xs" color="danger" iconType="cross" onClick={() => setVictim(p)}>Kill</EuiButtonEmpty>,
    },
  ];

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem><EuiText size="xs" color="subdued">{data ? `${data.length} process(es)` : 'Querying the endpoint…'} · live</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} title="Could not read the process list" />
      <EuiInMemoryTable
        items={data ?? []}
        loading={loading && !data}
        columns={columns}
        search={{ box: { incremental: true, placeholder: 'Filter by name, user, command…' } }}
        pagination={{ initialPageSize: 50, pageSizeOptions: [50, 100, 250] }}
        sorting={{ sort: { field: 'memory', direction: 'desc' } }}
        message={loading ? 'Querying…' : 'No processes'}
      />
      {victim ? (
        <EuiConfirmModal
          title={`Terminate ${victim.name}?`}
          onCancel={() => setVictim(null)}
          onConfirm={doKill}
          confirmButtonText="Terminate"
          cancelButtonText="Cancel"
          buttonColor="danger"
          isLoading={busy}
        >
          <p>PID <EuiCode>{victim.pid}</EuiCode> ({victim.username || 'unknown user'}) will be sent a terminate signal. Killing a critical process can destabilise the endpoint.</p>
        </EuiConfirmModal>
      ) : null}
    </>
  );
};
