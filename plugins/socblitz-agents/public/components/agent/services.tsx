import React, { useState } from 'react';
import {
  EuiInMemoryTable, EuiButton, EuiButtonEmpty, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiHealth, EuiConfirmModal, EuiToolTip,
} from '@elastic/eui';
import type { AgentCtx } from '../agent_detail';
import type { RemoteClient, ServiceEntry } from '../../../common';
import { useAsync, ErrorCallout } from '../common';

type Action = 'start' | 'stop' | 'restart';

/** Live service list from the endpoint (SocBlitz.Remote.Services), with start/stop/restart. */
export const Services = ({ client, remote, core }: AgentCtx & { client: RemoteClient }) => {
  const { data, error, loading, reload } = useAsync(() => remote.services(client.client_id), [client.client_id]);
  const [confirm, setConfirm] = useState<{ svc: ServiceEntry; action: Action } | null>(null);
  const [busy, setBusy] = useState(false);

  const run = async () => {
    if (!confirm) return;
    setBusy(true);
    try {
      const r = await remote.serviceControl(client.client_id, confirm.svc.name, confirm.action);
      if (r.return_code && r.return_code !== 0) {
        core.notifications.toasts.addWarning(`${confirm.action} ${confirm.svc.name}: exit ${r.return_code}${r.stderr ? ` — ${r.stderr.slice(0, 200)}` : ''}`);
      } else {
        core.notifications.toasts.addSuccess(`${confirm.action} sent to ${confirm.svc.name}`);
      }
      setTimeout(reload, 1200);
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
      setConfirm(null);
    }
  };

  const btn = (svc: ServiceEntry, action: Action, icon: string, disabled: boolean) => (
    <EuiToolTip content={action}>
      <EuiButtonEmpty size="xs" iconType={icon} isDisabled={disabled} onClick={() => setConfirm({ svc, action })}
        color={action === 'stop' ? 'danger' : 'primary'}>{action}</EuiButtonEmpty>
    </EuiToolTip>
  );

  const columns = [
    { field: 'display_name', name: 'Service', sortable: true, truncateText: true, render: (d: string, s: ServiceEntry) => d || s.name },
    { field: 'name', name: 'Unit / name', sortable: true, truncateText: true },
    {
      field: 'state', name: 'State', width: '110px', sortable: true,
      render: (state: string) => <EuiHealth color={state === 'running' ? 'success' : state === 'stopped' ? 'subdued' : 'warning'}>{state || '—'}</EuiHealth>,
    },
    { field: 'start_mode', name: 'Start', width: '100px', sortable: true },
    { field: 'pid', name: 'PID', width: '80px', render: (p: number) => (p ? p : '—') },
    {
      name: 'Actions', width: '210px',
      render: (s: ServiceEntry) => {
        const running = s.state === 'running';
        return (
          <EuiFlexGroup gutterSize="none" responsive={false}>
            <EuiFlexItem grow={false}>{btn(s, 'start', 'play', running)}</EuiFlexItem>
            <EuiFlexItem grow={false}>{btn(s, 'stop', 'stop', !running)}</EuiFlexItem>
            <EuiFlexItem grow={false}>{btn(s, 'restart', 'refresh', false)}</EuiFlexItem>
          </EuiFlexGroup>
        );
      },
    },
  ];

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" responsive={false}>
        <EuiFlexItem><EuiText size="xs" color="subdued">{data ? `${data.length} service(s)` : 'Querying the endpoint…'} · live</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} title="Could not read the service list" />
      <EuiInMemoryTable
        items={data ?? []}
        loading={loading && !data}
        columns={columns}
        search={{ box: { incremental: true, placeholder: 'Filter services…' } }}
        pagination={{ initialPageSize: 50, pageSizeOptions: [50, 100, 250] }}
        sorting={{ sort: { field: 'display_name', direction: 'asc' } }}
        message={loading ? 'Querying…' : 'No services'}
      />
      {confirm ? (
        <EuiConfirmModal
          title={`${confirm.action[0].toUpperCase()}${confirm.action.slice(1)} ${confirm.svc.display_name || confirm.svc.name}?`}
          onCancel={() => setConfirm(null)}
          onConfirm={run}
          confirmButtonText={confirm.action}
          cancelButtonText="Cancel"
          buttonColor={confirm.action === 'stop' ? 'danger' : 'primary'}
          isLoading={busy}
        >
          <p>Service <code>{confirm.svc.name}</code> will be asked to {confirm.action} on the endpoint.</p>
        </EuiConfirmModal>
      ) : null}
    </>
  );
};
