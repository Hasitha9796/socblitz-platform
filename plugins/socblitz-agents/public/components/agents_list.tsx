import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiInMemoryTable, EuiBadge, EuiButton, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText,
  EuiConfirmModal, EuiToolTip, EuiLink,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, AgentStatus, OsBadge, StatPanel } from './common';
import type { Agent } from '../../common';

export const AgentsList = ({ wazuh, core }: AppDeps) => {
  const history = useHistory();
  const { data, error, loading, reload } = useAsync(() => wazuh.agents({ limit: 1000 }), [], { intervalMs: 30000 });
  const [selected, setSelected] = useState<Agent[]>([]);
  const [confirm, setConfirm] = useState<null | 'restart' | 'delete'>(null);
  const [busy, setBusy] = useState(false);

  const items = data?.items ?? [];
  const count = (s: string) => items.filter((a) => a.status === s).length;

  const act = async (what: 'restart' | 'delete') => {
    setBusy(true);
    try {
      const ids = selected.map((a) => a.id);
      if (what === 'restart') await wazuh.restartAgents(ids);
      else await wazuh.deleteAgents(ids);
      core.notifications.toasts.addSuccess(`${what === 'restart' ? 'Restarted' : 'Removed'} ${ids.length} agent(s)`);
      setSelected([]);
      reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
      setConfirm(null);
    }
  };

  return (
    <>
      <ErrorCallout error={error} title="Could not read agents from the manager" />
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="m" wrap>
        <StatPanel title="Agents" value={data?.total ?? '—'} />
        <StatPanel title="Active" value={count('active')} color="success" />
        <StatPanel title="Disconnected" value={count('disconnected')} color={count('disconnected') ? 'danger' : undefined} />
        <StatPanel title="Pending" value={count('pending')} color="warning" />
        <StatPanel title="Never connected" value={count('never_connected')} />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup alignItems="center" gutterSize="s">
        <EuiFlexItem>
          <EuiText size="xs" color="subdued">
            Click a name to open the endpoint (remote shell, files, processes, services, inventory, monitoring). Select agents to restart or remove them. Removing an agent deletes its registration on the manager; the endpoint keeps running until its package is uninstalled.
          </EuiText>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>Refresh</EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="refresh" isDisabled={!selected.length} onClick={() => setConfirm('restart')}>
            Restart{selected.length ? ` (${selected.length})` : ''}
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" color="danger" iconType="trash" isDisabled={!selected.length} onClick={() => setConfirm('delete')}>
            Remove{selected.length ? ` (${selected.length})` : ''}
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton fill size="s" iconType="plusInCircle" onClick={() => history.push('/deploy')}>Deploy new agent</EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiInMemoryTable<Agent>
        items={items}
        itemId="id"
        loading={loading && !data}
        search={{ box: { incremental: true, placeholder: 'Search name, IP, group, version…' } }}
        pagination={{ initialPageSize: 25, pageSizeOptions: [25, 50, 100] }}
        sorting={{ sort: { field: 'name', direction: 'asc' } }}
        selection={{ onSelectionChange: setSelected, selectable: () => true }}
        isSelectable
        columns={[
          { field: 'id', name: 'ID', width: '70px', sortable: true },
          { field: 'name', name: 'Name', sortable: true, render: (n: string, a: Agent) => (
              <EuiLink onClick={() => history.push(`/agents/${a.id}`)}>{n}</EuiLink>
            ) },
          { field: 'ip', name: 'IP', sortable: true },
          { field: 'status', name: 'Status', sortable: true, render: (s: string) => <AgentStatus status={s} /> },
          { name: 'OS', render: (a: Agent) => (
              <EuiToolTip content={a.os?.name ? `${a.os.name} ${a.os.version ?? ''}` : 'unknown'}>
                <span><OsBadge agent={a} /></span>
              </EuiToolTip>
            ) },
          { field: 'version', name: 'Agent', sortable: true, render: (v: string) => v || '—' },
          { field: 'group', name: 'Groups', render: (g: string[] = []) => (
              <>{g.length ? g.map((n) => <EuiBadge key={n} color="hollow">{n}</EuiBadge>) : <EuiText size="xs" color="subdued">—</EuiText>}</>
            ) },
          { field: 'lastKeepAlive', name: 'Last seen', render: (t: string) => (t && !t.startsWith('9999') ? new Date(t).toLocaleString() : '—') },
        ]}
      />
      {confirm ? (
        <EuiConfirmModal
          title={confirm === 'restart' ? `Restart ${selected.length} agent(s)?` : `Remove ${selected.length} agent(s)?`}
          onCancel={() => setConfirm(null)}
          onConfirm={() => act(confirm)}
          cancelButtonText="Cancel"
          confirmButtonText={confirm === 'restart' ? 'Restart' : 'Remove'}
          buttonColor={confirm === 'delete' ? 'danger' : 'primary'}
          isLoading={busy}
        >
          {confirm === 'delete' ? (
            <p>Their registration is deleted on the manager. Each endpoint keeps running and reporting until you uninstall its package, and it can re-enrol.</p>
          ) : (
            <p>Each selected agent restarts and reloads its configuration. Collection pauses for a few seconds.</p>
          )}
        </EuiConfirmModal>
      ) : null}
    </>
  );
};
