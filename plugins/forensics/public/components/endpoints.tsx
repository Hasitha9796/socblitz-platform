import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiInMemoryTable,
  EuiBadge,
  EuiLink,
  EuiButtonIcon,
  EuiToolTip,
  EuiFlexGroup,
  EuiFlexItem,
  EuiButton,
  EuiSpacer,
  EuiText,
  EuiFilterGroup,
  EuiFilterButton,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, OnlineHealth, OsBadge, ago } from './common';
import type { Endpoint } from '../../common';
import { CollectFlyout } from './collect_flyout';

type Filter = 'all' | 'both' | 'wazuh_only' | 'vr_only';

export const Endpoints = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const { data, error, loading, reload } = useAsync(() => api.endpoints(), [], { intervalMs: 60000 });
  const [filter, setFilter] = useState<Filter>('all');
  const [collectFor, setCollectFor] = useState<Endpoint | null>(null);

  const items = (data?.endpoints ?? []).filter((e) =>
    filter === 'all' ? true : filter === 'both' ? e.wazuh && e.velociraptor : filter === 'wazuh_only' ? e.wazuh && !e.velociraptor : !e.wazuh && e.velociraptor
  );
  const sum = data?.summary;

  return (
    <>
      <ErrorCallout error={error} />
      <EuiFlexGroup alignItems="center" gutterSize="m">
        <EuiFlexItem grow={false}>
          <EuiFilterGroup>
            <EuiFilterButton hasActiveFilters={filter === 'all'} onClick={() => setFilter('all')} numFilters={data?.endpoints.length}>
              All
            </EuiFilterButton>
            <EuiFilterButton hasActiveFilters={filter === 'both'} onClick={() => setFilter('both')} numFilters={sum?.both}>
              Wazuh + Forensics
            </EuiFilterButton>
            <EuiFilterButton hasActiveFilters={filter === 'wazuh_only'} onClick={() => setFilter('wazuh_only')} numFilters={sum?.wazuh_only} color="danger">
              Wazuh only
            </EuiFilterButton>
            <EuiFilterButton hasActiveFilters={filter === 'vr_only'} onClick={() => setFilter('vr_only')} numFilters={sum?.velociraptor_only}>
              Forensics only
            </EuiFilterButton>
          </EuiFilterGroup>
        </EuiFlexItem>
        <EuiFlexItem />
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>
            Refresh
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiText size="xs" color="subdued">
        Wazuh agents (from <code>wazuh-monitoring-*</code>) are matched to Digital Forensics clients by hostname, then FQDN, then IP. &quot;Wazuh only&quot; rows are agents that
        haven&apos;t reported a Digital Forensics client yet — rebuild/redeploy their agent with the forensics bundle.
      </EuiText>
      <EuiSpacer size="s" />
      <EuiInMemoryTable<Endpoint>
        items={items}
        itemId="key"
        loading={loading && !data}
        search={{ box: { incremental: true, placeholder: 'Search hostname, IP, label, agent id…' } }}
        pagination={{ initialPageSize: 25, pageSizeOptions: [25, 50, 100] }}
        sorting={{ sort: { field: 'hostname', direction: 'asc' } }}
        columns={[
          {
            field: 'hostname',
            name: 'Host',
            sortable: true,
            render: (h: string, e) =>
              e.velociraptor ? <EuiLink onClick={() => history.push(`/endpoints/${e.velociraptor!.client_id}`)}>{h}</EuiLink> : <span>{h}</span>,
          },
          {
            name: 'Wazuh agent',
            render: (e: Endpoint) =>
              e.wazuh ? (
                <EuiToolTip content={`${e.wazuh.os_name} · v${e.wazuh.version} · ${e.wazuh.ip}`}>
                  <span>
                    <OnlineHealth online={e.wazuh.status === 'active'} label={`#${e.wazuh.id} ${e.wazuh.status}`} />
                  </span>
                </EuiToolTip>
              ) : (
                <EuiBadge color="hollow">no agent</EuiBadge>
              ),
          },
          {
            name: 'Forensics client',
            render: (e: Endpoint) =>
              e.velociraptor ? (
                <EuiToolTip content={`${e.velociraptor.client_id} · last seen ${ago(e.velociraptor.last_seen_at)} · ${e.velociraptor.last_ip}`}>
                  <span>
                    <OnlineHealth online={e.velociraptor.online} label={e.velociraptor.online ? 'online' : `seen ${ago(e.velociraptor.last_seen_at)}`} />
                  </span>
                </EuiToolTip>
              ) : (
                <EuiBadge color="danger">missing</EuiBadge>
              ),
          },
          { name: 'OS', render: (e: Endpoint) => <OsBadge os={e.velociraptor?.os || e.wazuh?.os_platform} /> },
          {
            name: 'IP',
            render: (e: Endpoint) => e.velociraptor?.last_ip?.replace(/:\d+$/, '') || e.wazuh?.ip || '—',
          },
          {
            name: 'Labels',
            render: (e: Endpoint) => (
              <>
                {(e.velociraptor?.labels ?? []).map((l) => (
                  <EuiBadge key={l} color="hollow">
                    {l}
                  </EuiBadge>
                ))}
                {(e.wazuh?.group ?? []).map((g) => (
                  <EuiBadge key={`g-${g}`} color="default">
                    {g}
                  </EuiBadge>
                ))}
              </>
            ),
          },
          {
            field: 'match',
            name: 'Match',
            render: (m: string) => (m === 'none' ? <EuiText size="xs" color="subdued">—</EuiText> : <EuiBadge color="success">{m}</EuiBadge>),
          },
          {
            name: 'Actions',
            width: '120px',
            render: (e: Endpoint) =>
              e.velociraptor ? (
                <>
                  <EuiToolTip content="Collect artifacts">
                    <EuiButtonIcon iconType="play" aria-label="Collect" onClick={() => setCollectFor(e)} />
                  </EuiToolTip>
                  <EuiToolTip content="Open endpoint">
                    <EuiButtonIcon iconType="inspect" aria-label="Open" onClick={() => history.push(`/endpoints/${e.velociraptor!.client_id}`)} />
                  </EuiToolTip>
                </>
              ) : null,
          },
        ]}
      />
      {collectFor?.velociraptor ? (
        <CollectFlyout
          api={api}
          core={core}
          target={{ clientId: collectFor.velociraptor.client_id, hostname: collectFor.hostname, os: collectFor.velociraptor.os }}
          onClose={() => setCollectFor(null)}
          onStarted={(flowId) => {
            setCollectFor(null);
            history.push(`/endpoints/${collectFor.velociraptor!.client_id}/flows/${flowId}`);
          }}
        />
      ) : null}
    </>
  );
};
