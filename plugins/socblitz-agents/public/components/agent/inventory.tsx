import React, { useState } from 'react';
import { EuiTabs, EuiTab, EuiSpacer, EuiInMemoryTable, EuiText } from '@elastic/eui';
import type { AgentCtx } from '../agent_detail';
import { useAsync, ErrorCallout, humanSize, fmtTime } from '../common';

/**
 * Wazuh syscollector data, straight from the manager: what the agent last
 * reported on its own scan schedule (hourly by default), not a live query.
 */
const KINDS = (isWindows: boolean) => [
  { id: 'packages', label: 'Software' },
  ...(isWindows ? [{ id: 'hotfixes', label: 'Hotfixes' }] : []),
  { id: 'ports', label: 'Open ports' },
  { id: 'processes', label: 'Processes (last scan)' },
  { id: 'netiface', label: 'Network interfaces' },
  { id: 'netaddr', label: 'Addresses' },
];

const COLUMNS: Record<string, any[]> = {
  packages: [
    { field: 'name', name: 'Name', sortable: true },
    { field: 'version', name: 'Version', sortable: true },
    { field: 'vendor', name: 'Vendor', sortable: true, truncateText: true },
    { field: 'format', name: 'Type', sortable: true, width: '90px' },
    { field: 'architecture', name: 'Arch', width: '80px' },
    { field: 'size', name: 'Size', width: '90px', sortable: true, render: (s: number) => (s ? humanSize(s) : '—') },
    { field: 'install_time', name: 'Installed', width: '160px', sortable: true, render: (t: string) => (t ? fmtTime(t) : '—') },
  ],
  hotfixes: [
    { field: 'hotfix', name: 'Hotfix', sortable: true },
    { name: 'Scanned', render: (r: any) => fmtTime(r.scan?.time) },
  ],
  ports: [
    { field: 'protocol', name: 'Proto', width: '70px', sortable: true },
    { name: 'Local', render: (r: any) => `${r.local?.ip ?? ''}:${r.local?.port ?? ''}` },
    { name: 'Remote', render: (r: any) => (r.remote?.ip ? `${r.remote.ip}:${r.remote.port}` : '—') },
    { field: 'state', name: 'State', sortable: true, width: '110px' },
    { field: 'process', name: 'Process', sortable: true },
    { field: 'pid', name: 'PID', width: '80px' },
  ],
  processes: [
    { field: 'pid', name: 'PID', width: '80px', sortable: true },
    { field: 'name', name: 'Name', sortable: true },
    { field: 'euser', name: 'User', sortable: true, width: '120px' },
    { field: 'state', name: 'State', width: '70px' },
    { field: 'cmd', name: 'Command', truncateText: true },
    { field: 'vm_size', name: 'VM size', width: '100px', sortable: true, render: (s: number) => (s ? humanSize(s * 1024) : '—') },
    { field: 'start_time', name: 'Started', width: '160px', render: (t: number) => (t ? fmtTime(t * 1000) : '—') },
  ],
  netiface: [
    { field: 'name', name: 'Interface', sortable: true },
    { field: 'type', name: 'Type', width: '100px' },
    { field: 'state', name: 'State', width: '80px' },
    { field: 'mac', name: 'MAC', width: '160px' },
    { field: 'mtu', name: 'MTU', width: '70px' },
    { name: 'RX / TX', render: (r: any) => `${humanSize(r.rx?.bytes ?? 0)} / ${humanSize(r.tx?.bytes ?? 0)}` },
  ],
  netaddr: [
    { field: 'iface', name: 'Interface', sortable: true },
    { field: 'proto', name: 'Proto', width: '80px' },
    { field: 'address', name: 'Address', sortable: true },
    { field: 'netmask', name: 'Netmask' },
    { field: 'broadcast', name: 'Broadcast' },
  ],
};

export const Inventory = ({ agent, wazuh }: AgentCtx) => {
  const isWindows = (agent.os?.platform || agent.os?.name || '').toLowerCase().includes('win');
  const kinds = KINDS(isWindows);
  const [kind, setKind] = useState(kinds[0].id);
  const { data, error, loading } = useAsync(() => wazuh.inventory(agent.id, kind), [agent.id, kind]);
  const scanned = data?.items?.[0]?.scan?.time;
  return (
    <>
      <EuiTabs size="s">
        {kinds.map((k) => <EuiTab key={k.id} isSelected={kind === k.id} onClick={() => setKind(k.id)}>{k.label}</EuiTab>)}
      </EuiTabs>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} title="Could not read inventory from the manager" />
      <EuiText size="xs" color="subdued">
        {data ? <>{data.total} item(s)</> : null}{scanned ? <> · last scan {fmtTime(scanned)}</> : null}
        {' '}· reported by the agent's syscollector module; the Processes and Services tabs show a live view.
      </EuiText>
      <EuiSpacer size="s" />
      <EuiInMemoryTable
        items={data?.items ?? []}
        loading={loading}
        columns={COLUMNS[kind] ?? COLUMNS.packages}
        search={{ box: { incremental: true, placeholder: 'Filter…' } }}
        pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100, 250] }}
        sorting
        tableLayout="auto"
      />
    </>
  );
};
