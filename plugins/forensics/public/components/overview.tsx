import React from 'react';
import { useHistory } from 'react-router-dom';
import { EuiFlexGroup, EuiSpacer, EuiPanel, EuiTitle, EuiBasicTable, EuiCallOut, EuiButton, EuiLink, EuiText } from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, StatPanel, ErrorCallout, Loading, StateBadge, fmtTime } from './common';
import type { VrHunt } from '../../common';

export const Overview = ({ api }: AppDeps) => {
  const history = useHistory();
  const status = useAsync(() => api.status(), [], { intervalMs: 30000 });
  const endpoints = useAsync(() => api.endpoints(), [], { intervalMs: 60000 });
  const hunts = useAsync(() => api.hunts(), []);

  if (status.loading && !status.data) return <Loading text="Contacting Digital Forensics…" />;
  const s = status.data;

  if (s && !s.configured) {
    return (
      <EuiCallOut title="Digital Forensics is not connected yet" color="primary" iconType="wrench">
        <p>
          No API client config was found at <code>{s.api_config_path}</code>. Follow the steps under <EuiLink onClick={() => history.push('/setup')}>Setup</EuiLink> to
          install the Digital Forensics server and connect this dashboard.
        </p>
        <EuiButton size="s" onClick={() => history.push('/setup')}>Open Setup</EuiButton>
      </EuiCallOut>
    );
  }

  const sum = endpoints.data?.summary;
  return (
    <>
      <ErrorCallout error={status.error ?? s?.error} title="Digital Forensics connection problem" />
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="m" wrap>
        <StatPanel title="Digital Forensics clients" value={s?.clients_total ?? '—'} onClick={() => history.push('/endpoints')} />
        <StatPanel title="Online now" value={s?.clients_online ?? '—'} color="success" onClick={() => history.push('/endpoints')} />
        <StatPanel title="Wazuh agents" value={sum?.wazuh_agents ?? '—'} onClick={() => history.push('/endpoints')} />
        <StatPanel title="Agents with forensics" value={sum?.both ?? '—'} color="success" onClick={() => history.push('/endpoints')} />
        <StatPanel title="Agents without forensics" value={sum?.wazuh_only ?? '—'} color={sum?.wazuh_only ? 'danger' : undefined} onClick={() => history.push('/endpoints')} />
        <StatPanel title="Hunts running" value={s?.hunts_running ?? '—'} color="primary" onClick={() => history.push('/hunts')} />
      </EuiFlexGroup>
      <EuiSpacer size="l" />
      <EuiPanel hasBorder hasShadow={false}>
        <EuiTitle size="xs">
          <h3>Recent hunts</h3>
        </EuiTitle>
        <EuiSpacer size="s" />
        <ErrorCallout error={hunts.error} />
        <EuiBasicTable<VrHunt>
          items={(hunts.data ?? []).slice(0, 8)}
          loading={hunts.loading}
          columns={[
            { field: 'hunt_id', name: 'Hunt', render: (id: string, h) => <EuiLink onClick={() => history.push(`/hunts/${id}`)}>{h.hunt_description || id}</EuiLink> },
            { field: 'artifacts', name: 'Artifacts', render: (a: string[]) => a.join(', ') },
            { field: 'state', name: 'State', render: (st: string) => <StateBadge state={st} /> },
            { field: 'total_clients_scheduled', name: 'Scheduled', align: 'right' },
            { field: 'total_clients_with_results', name: 'With results', align: 'right' },
            { field: 'create_time', name: 'Created', render: fmtTime },
          ]}
          noItemsMessage="No hunts yet."
        />
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiText size="xs" color="subdued">
        Server {s?.server_name ?? '—'} · Digital Forensics {s?.server_version ?? '—'} · API {s?.api_endpoint ?? '—'}
      </EuiText>
    </>
  );
};
