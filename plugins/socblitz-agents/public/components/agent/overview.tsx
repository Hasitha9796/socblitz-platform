import React from 'react';
import { useHistory } from 'react-router-dom';
import { EuiFlexGroup, EuiFlexItem, EuiPanel, EuiTitle, EuiSpacer, EuiDescriptionList, EuiText, EuiCallOut, EuiButton, EuiProgress, EuiBadge } from '@elastic/eui';
import type { AgentCtx } from '../agent_detail';
import { useAsync, Loading, humanSize, humanDuration, fmtTime, pctColor, ago, PctBadge } from '../common';

const Panel = ({ title, children, grow = 1 }: { title: string; children: React.ReactNode; grow?: number | false }) => (
  <EuiFlexItem grow={grow as any}>
    <EuiPanel paddingSize="m" hasBorder hasShadow={false}>
      <EuiTitle size="xs"><h3>{title}</h3></EuiTitle>
      <EuiSpacer size="s" />
      {children}
    </EuiPanel>
  </EuiFlexItem>
);

export const Overview = ({ agent, client, wazuh, remote, remoteReason, endpointsLoading }: AgentCtx & { remoteReason?: string; endpointsLoading: boolean }) => {
  const history = useHistory();
  const os = useAsync(() => wazuh.inventory(agent.id, 'os', { limit: 1 }).then((r) => r.items[0]).catch(() => undefined), [agent.id]);
  const hw = useAsync(() => wazuh.inventory(agent.id, 'hardware', { limit: 1 }).then((r) => r.items[0]).catch(() => undefined), [agent.id]);
  const stats = useAsync(() => (client ? remote.stats(client.client_id, 1).catch(() => []) : Promise.resolve([])), [client?.client_id], { intervalMs: 60000 });
  const latest = stats.data?.length ? stats.data[stats.data.length - 1] : undefined;

  const agentFacts = [
    { title: 'Agent version', description: agent.version || '—' },
    { title: 'Groups', description: (agent.group ?? []).map((g) => <EuiBadge key={g} color="hollow">{g}</EuiBadge>) as any },
    { title: 'Registered', description: fmtTime(agent.dateAdd) },
    { title: 'Last keep-alive', description: agent.lastKeepAlive && !agent.lastKeepAlive.startsWith('9999') ? fmtTime(agent.lastKeepAlive) : '—' },
    { title: 'Manager node', description: agent.node_name || agent.manager || '—' },
    { title: 'Config status', description: agent.group_config_status || '—' },
  ];
  const o = os.data ?? {};
  const h = hw.data ?? {};
  const osFacts = [
    { title: 'OS', description: o?.os?.name ? `${o.os.name} ${o.os.version ?? ''}` : agent.os?.name ? `${agent.os.name} ${agent.os.version ?? ''}` : '—' },
    { title: 'Kernel / build', description: o?.os?.build || o?.version || agent.os?.uname || '—' },
    { title: 'Architecture', description: o?.architecture || '—' },
    { title: 'Hostname', description: o?.hostname || agent.name },
    { title: 'CPU', description: h?.cpu?.name ? `${h.cpu.name} (${h.cpu.cores ?? '?'} cores)` : '—' },
    { title: 'RAM', description: h?.ram?.total ? humanSize(h.ram.total * 1024) : '—' },
    { title: 'Board serial', description: h?.board_serial || '—' },
  ];

  return (
    <>
      {!client && !endpointsLoading ? (
        <>
          <EuiCallOut title="Remote management is not available for this endpoint" color="warning" iconType="help" size="s">
            <p>{remoteReason}</p>
          </EuiCallOut>
          <EuiSpacer size="m" />
        </>
      ) : null}
      <EuiFlexGroup gutterSize="m" wrap>
        <Panel title="Agent">
          <EuiDescriptionList type="column" compressed listItems={agentFacts} />
        </Panel>
        <Panel title="System (inventory)">
          {os.loading && hw.loading ? <Loading /> : <EuiDescriptionList type="column" compressed listItems={osFacts} />}
        </Panel>
        <Panel title="Resources (last sample)">
          {!client ? (
            <EuiText size="s" color="subdued">Needs the forensics client.</EuiText>
          ) : stats.loading && !stats.data ? (
            <Loading />
          ) : !latest ? (
            <EuiText size="s" color="subdued">
              No samples yet. Turn on fleet monitoring under the <a onClick={() => history.push('/monitoring')}>Monitoring</a> tab.
            </EuiText>
          ) : (
            <>
              {[
                { label: 'CPU', pct: latest.cpu_percent },
                { label: `Memory (${humanSize(latest.mem_used)} of ${humanSize(latest.mem_total)})`, pct: latest.mem_used_percent },
                ...latest.disks.map((d) => ({ label: `Disk ${d.mount} (${humanSize(d.used)} of ${humanSize(d.total)})`, pct: d.used_percent })),
              ].map((m) => (
                <div key={m.label} style={{ marginBottom: 8 }}>
                  <EuiFlexGroup justifyContent="spaceBetween" gutterSize="s" responsive={false}>
                    <EuiFlexItem><EuiText size="xs">{m.label}</EuiText></EuiFlexItem>
                    <EuiFlexItem grow={false}><PctBadge pct={m.pct} /></EuiFlexItem>
                  </EuiFlexGroup>
                  <EuiProgress value={Math.min(100, m.pct)} max={100} size="s" color={pctColor(m.pct)} />
                </div>
              ))}
              <EuiText size="xs" color="subdued">
                Uptime {humanDuration(latest.uptime)} · sampled {ago(latest.timestamp * 1000)}
              </EuiText>
            </>
          )}
        </Panel>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {client ? (
        <EuiFlexGroup gutterSize="s" wrap>
          {[
            ['shell', 'Open remote shell', 'console'],
            ['files', 'Browse files', 'folderOpen'],
            ['processes', 'Processes', 'list'],
            ['services', 'Services', 'gear'],
            ['inventory', 'Inventory', 'package'],
          ].map(([tab, label, icon]) => (
            <EuiFlexItem key={tab} grow={false}>
              <EuiButton size="s" iconType={icon} onClick={() => history.push(`/agents/${agent.id}/${tab}`)}>{label}</EuiButton>
            </EuiFlexItem>
          ))}
        </EuiFlexGroup>
      ) : null}
    </>
  );
};
