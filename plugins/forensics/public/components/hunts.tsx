import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import { EuiInMemoryTable, EuiLink, EuiButton, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiProgress } from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, StateBadge, fmtTime } from './common';
import { CollectFlyout } from './collect_flyout';
import type { VrHunt } from '../../common';

export const Hunts = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const { data, error, loading, reload } = useAsync(() => api.hunts(), [], { intervalMs: 20000 });
  const [creating, setCreating] = useState(false);

  return (
    <>
      <EuiFlexGroup alignItems="center">
        <EuiFlexItem>
          <EuiText size="s" color="subdued">
            A hunt runs an artifact across the fleet — every matching endpoint picks it up when it next checks in, including ones that are offline now.
          </EuiText>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton size="s" iconType="refresh" onClick={reload} isLoading={loading}>
            Refresh
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiButton fill size="s" iconType="plusInCircle" onClick={() => setCreating(true)}>
            New hunt
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiInMemoryTable<VrHunt>
        items={data ?? []}
        itemId="hunt_id"
        loading={loading && !data}
        search={{ box: { incremental: true } }}
        pagination={{ initialPageSize: 25 }}
        sorting={{ sort: { field: 'create_time', direction: 'desc' } }}
        columns={[
          {
            field: 'hunt_description',
            name: 'Hunt',
            sortable: true,
            render: (d: string, h) => <EuiLink onClick={() => history.push(`/hunts/${h.hunt_id}`)}>{d || h.hunt_id}</EuiLink>,
          },
          { field: 'artifacts', name: 'Artifacts', render: (a: string[]) => a.join(', ') },
          { field: 'state', name: 'State', sortable: true, render: (s: string) => <StateBadge state={s} /> },
          {
            name: 'Progress',
            width: '180px',
            render: (h: VrHunt) => (
              <div style={{ width: '100%' }}>
                <EuiProgress value={h.total_clients_with_results} max={Math.max(1, h.total_clients_scheduled)} size="s" color="success" />
                <EuiText size="xs" color="subdued">
                  {h.total_clients_with_results}/{h.total_clients_scheduled} endpoints{h.total_clients_with_errors ? `, ${h.total_clients_with_errors} errors` : ''}
                </EuiText>
              </div>
            ),
          },
          { field: 'creator', name: 'By' },
          { field: 'create_time', name: 'Created', sortable: true, render: fmtTime },
          { field: 'expires', name: 'Expires', render: fmtTime },
        ]}
      />
      {creating ? (
        <CollectFlyout
          api={api}
          core={core}
          mode="hunt"
          onClose={() => setCreating(false)}
          onStarted={(huntId) => {
            setCreating(false);
            history.push(`/hunts/${huntId}`);
          }}
        />
      ) : null}
    </>
  );
};
