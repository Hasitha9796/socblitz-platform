import React, { useMemo } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiFlexGroup, EuiFlexItem, EuiTitle, EuiTabs, EuiTab, EuiSpacer, EuiButtonEmpty, EuiBadge, EuiText, EuiHealth, EuiToolTip,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, AgentStatus, OsBadge, ago, Unavailable } from './common';
import type { Agent, RemoteClient, RemoteStatus } from '../../common';
import { Overview } from './agent/overview';
import { Inventory } from './agent/inventory';
import { Shell } from './agent/shell';
import { Files } from './agent/files';
import { Processes } from './agent/processes';
import { Services } from './agent/services';
import { AgentMonitoring } from './agent/monitoring';

export interface AgentCtx extends AppDeps {
  agent: Agent;
  /** The Digital Forensics client joined to this agent, when there is one. */
  client?: RemoteClient;
  status?: RemoteStatus;
  reloadAgent: () => void;
}

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'inventory', label: 'Inventory' },
  { id: 'shell', label: 'Remote shell', remote: true },
  { id: 'files', label: 'Files', remote: true },
  { id: 'processes', label: 'Processes', remote: true },
  { id: 'services', label: 'Services', remote: true },
  { id: 'monitoring', label: 'Monitoring', remote: true },
];

export const AgentDetail = ({ agentId, tab = 'overview', ...deps }: AppDeps & { agentId: string; tab?: string }) => {
  const history = useHistory();
  const { wazuh, remote } = deps;
  const agentQ = useAsync(() => wazuh.agent(agentId), [agentId]);
  const statusQ = useAsync(() => remote.status().catch(() => undefined), []);
  // The join runs server-side (hostname → fqdn → ip); this picks our row.
  const endpointsQ = useAsync(() => (statusQ.data?.available ? remote.endpoints() : Promise.resolve([])), [statusQ.data?.available]);
  const client = useMemo(() => endpointsQ.data?.find((e) => e.agent_id === agentId)?.client, [endpointsQ.data, agentId]);

  if (agentQ.loading && !agentQ.data) return <Loading text="Loading agent…" />;
  if (agentQ.error) return <ErrorCallout error={agentQ.error} title="Could not read the agent from the manager" />;
  const agent = agentQ.data;
  if (!agent) return <ErrorCallout error={`No agent with id ${agentId} is enrolled.`} />;

  const ctx: AgentCtx = { ...deps, agent, client, status: statusQ.data, reloadAgent: agentQ.reload };
  const remoteOk = Boolean(statusQ.data?.available && client);
  const remoteReason = !statusQ.data?.available
    ? statusQ.data?.reason
    : endpointsQ.loading
    ? undefined
    : `No SocBlitz Forensics client is enrolled for "${agent.name}". The SocBlitz Agent package for ${agent.os?.platform || 'this platform'} includes it; if it was installed, check that the endpoint can reach the Digital Forensics server.`;

  const Body = () => {
    const def = TABS.find((t) => t.id === tab) ?? TABS[0];
    if (def.remote && !remoteOk) {
      if (endpointsQ.loading) return <Loading text="Looking up the forensics client…" />;
      return <Unavailable reason={remoteReason} title={`${def.label}: not available for this endpoint`} />;
    }
    switch (def.id) {
      case 'inventory': return <Inventory {...ctx} />;
      case 'shell': return <Shell {...ctx} client={client!} />;
      case 'files': return <Files {...ctx} client={client!} />;
      case 'processes': return <Processes {...ctx} client={client!} />;
      case 'services': return <Services {...ctx} client={client!} />;
      case 'monitoring': return <AgentMonitoring {...ctx} client={client!} />;
      default: return <Overview {...ctx} remoteReason={remoteReason} endpointsLoading={endpointsQ.loading} />;
    }
  };

  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="m" responsive={false}>
        <EuiFlexItem grow={false}>
          <EuiButtonEmpty iconType="arrowLeft" onClick={() => history.push('/')} size="s">Agents</EuiButtonEmpty>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiTitle size="m"><h2>{agent.name}</h2></EuiTitle>
        </EuiFlexItem>
        <EuiFlexItem grow={false}><AgentStatus status={agent.status} /></EuiFlexItem>
        <EuiFlexItem grow={false}><OsBadge agent={agent} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiBadge color="hollow">id {agent.id}</EuiBadge></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiText size="s" color="subdued">{agent.ip}</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}>
          {client ? (
            <EuiToolTip content={`Forensics client ${client.client_id} · v${client.agent_version} · last seen ${ago(client.last_seen_at / 1000)}`}>
              <EuiHealth color={client.online ? 'success' : 'danger'}>{client.online ? 'remote: online' : 'remote: offline'}</EuiHealth>
            </EuiToolTip>
          ) : (
            <EuiHealth color="subdued">{endpointsQ.loading ? 'remote: …' : 'remote: not enrolled'}</EuiHealth>
          )}
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiTabs size="s">
        {TABS.map((t) => (
          <EuiTab key={t.id} isSelected={tab === t.id} onClick={() => history.push(`/agents/${agentId}/${t.id}`)}
            disabled={t.remote && !remoteOk && !endpointsQ.loading && Boolean(statusQ.data) && !statusQ.data?.available}>
            {t.label}
          </EuiTab>
        ))}
      </EuiTabs>
      <EuiSpacer size="m" />
      <Body />
    </>
  );
};
