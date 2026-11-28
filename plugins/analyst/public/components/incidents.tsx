import React, { useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiBasicTable, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiSelect, EuiSpacer, EuiEmptyPrompt } from '@elastic/eui';
import type { AppDeps } from './app';
import { ErrorCallout, useAsync } from './common';
import { incidentColumns } from './overview';

export const IncidentsPage = ({ api, fixedStatus, pendingOnly }: AppDeps & { fixedStatus?: string; pendingOnly?: boolean }) => {
  const history = useHistory();
  const loc = useLocation();
  const [status, setStatus] = useState('');
  const [cls, setCls] = useState('');
  const [search, setSearch] = useState(new URLSearchParams(loc.search).get('search') ?? '');
  const [page, setPage] = useState(0);
  const size = 25;
  const st = fixedStatus ?? status;
  const { data, error, loading } = useAsync(() => api.incidents({ status: st || undefined, classification: cls || undefined, search: search || undefined, pending: pendingOnly || undefined, size, from: page * size }), [st, cls, search, page, pendingOnly], { intervalMs: 10000 });
  if (fixedStatus === 'review' && data && !data.total && !search && !cls) {
    return <EuiEmptyPrompt iconType="check" title={<h2>Nothing to review</h2>} body={<p>Incidents the AI was unsure about, could not investigate, or decided in shadow mode show up here.</p>} />;
  }
  if (pendingOnly && data && !data.total && !search && !cls) {
    return <EuiEmptyPrompt iconType="check" title={<h2>No actions waiting for approval</h2>} body={<p>When the AI investigates an escalated incident and proposes containment (block an IP, disable an account, isolate a host, collect evidence), it waits here for an analyst.</p>} />;
  }
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem style={{ minWidth: 260 }}><EuiFieldSearch compressed fullWidth placeholder="Search rule, title, agent, IP, user, client, case…" defaultValue={search} onSearch={(v) => { setSearch(v); setPage(0); }} /></EuiFlexItem>
        {!fixedStatus && !pendingOnly && <EuiFlexItem grow={false}><EuiSelect compressed prepend="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }} options={[
          { value: '', text: 'any' }, { value: 'escalated', text: 'escalated' }, { value: 'closed', text: 'closed' }, { value: 'review', text: 'needs review' },
          { value: 'queued,triaging', text: 'queued / investigating' }, { value: 'skipped', text: 'not triaged' },
        ]} /></EuiFlexItem>}
        <EuiFlexItem grow={false}><EuiSelect compressed prepend="Verdict" value={cls} onChange={(e) => { setCls(e.target.value); setPage(0); }} options={[
          { value: '', text: 'any' }, { value: 'true_positive', text: 'true positive' }, { value: 'suspicious', text: 'suspicious' }, { value: 'benign', text: 'benign' }, { value: 'false_positive', text: 'false positive' },
        ]} /></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiBasicTable
        loading={loading && !data}
        items={data?.items ?? []}
        columns={incidentColumns(history)}
        pagination={{ pageIndex: page, pageSize: size, totalItemCount: data?.total ?? 0, hidePerPageOptions: true }}
        onChange={({ page: p }: any) => p && setPage(p.index)}
        noItemsMessage="No incidents"
      />
    </>
  );
};
