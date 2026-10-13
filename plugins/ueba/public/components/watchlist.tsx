import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import { EuiButton, EuiButtonEmpty, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiInMemoryTable, EuiSelect, EuiSpacer, EuiText, EuiPanel } from '@elastic/eui';
import { EntityType, WatchlistEntry } from '../../common';
import type { AppDeps } from './app';
import { Cell, EntityCell, ErrorCallout, TypeIcon, fmtTs, nowrapCell, useAsync } from './common';

export const WatchlistPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const st = useAsync(() => api.status(), []);
  const { data, error, loading, reload } = useAsync(() => api.watchlist(), []);
  const [type, setType] = useState<EntityType>('user');
  const [entity, setEntity] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const add = async () => {
    if (!entity.trim()) return;
    setBusy(true);
    try { await api.watch(type, entity.trim(), note); setEntity(''); setNote(''); reload(); core.notifications.toasts.addSuccess('Added to the watchlist'); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  const remove = async (w: WatchlistEntry) => {
    try { await api.unwatch(w.id); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const canWrite = st.data?.can_write;
  return (
    <>
      <EuiText size="s" color="subdued">Watched entities get +10 risk, show up on the overview, and every risk-band escalation or notable anomaly on them is forwarded to the Wazuh manager with <code>socblitz_ueba.watchlisted: true</code> (rule 100705) regardless of the band thresholds.</EuiText>
      <EuiSpacer size="m" />
      {canWrite && (
        <EuiPanel hasShadow={false} hasBorder paddingSize="m">
          <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
            <EuiFlexItem grow={false}><EuiSelect compressed value={type} onChange={(e) => setType(e.target.value as EntityType)} options={[{ value: 'user', text: 'User' }, { value: 'host', text: 'Host' }, { value: 'ip', text: 'IP' }]} /></EuiFlexItem>
            <EuiFlexItem><EuiFieldText compressed placeholder={type === 'user' ? 'account name (case-insensitive, no domain)' : type === 'host' ? 'agent name' : 'IP address'} value={entity} onChange={(e) => setEntity(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && add()} /></EuiFlexItem>
            <EuiFlexItem><EuiFieldText compressed placeholder="note — why this one matters" value={note} onChange={(e) => setNote(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && add()} /></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton size="s" fill iconType="plusInCircle" onClick={add} isLoading={busy} isDisabled={!entity.trim()}>Watch</EuiButton></EuiFlexItem>
          </EuiFlexGroup>
        </EuiPanel>
      )}
      <EuiSpacer size="m" />
      <ErrorCallout error={error} />
      <EuiInMemoryTable
        items={data ?? []}
        loading={loading && !data}
        columns={[
          { field: 'entity_type', name: '', width: '32px', render: (t: EntityType) => <TypeIcon type={t} /> },
          { field: 'entity', name: 'Entity', width: '22%', sortable: true, ...nowrapCell,
            render: (n: string, w: WatchlistEntry) => <EntityCell name={n} onClick={() => history.push(`/entities/${w.entity_type}/${encodeURIComponent(n)}`)} /> },
          { field: 'note', name: 'Note', truncateText: true },
          { field: 'added_by', name: 'Added by', width: '150px', truncateText: true },
          { field: 'added_at', name: 'Since', width: '165px', sortable: true, ...nowrapCell, render: (t: string) => <Cell>{fmtTs(t)}</Cell> },
          ...(canWrite ? [{ name: '', width: '100px', render: (w: WatchlistEntry) => <EuiButtonEmpty size="xs" color="danger" iconType="trash" onClick={() => remove(w)}>Remove</EuiButtonEmpty> }] : []),
        ]}
        pagination={{ initialPageSize: 50 }}
        sorting={{ sort: { field: 'added_at', direction: 'desc' } }}
        message="The watchlist is empty."
      />
    </>
  );
};
