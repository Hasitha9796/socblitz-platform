import React, { useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import { EuiButtonEmpty, EuiButtonGroup, EuiFieldSearch, EuiFlexGroup, EuiFlexItem, EuiHealth, EuiInMemoryTable, EuiSelect, EuiSpacer, EuiText } from '@elastic/eui';
import { Anomaly, ANOMALY_KINDS, ANOMALY_LABEL } from '../../common';
import type { AppDeps } from './app';
import { Cell, EntityCell, ErrorCallout, SeverityBadge, fmtTs, nowrapCell, useAsync } from './common';

export const AnomaliesPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const params = new URLSearchParams(useLocation().search);
  const [status, setStatus] = useState<'open' | 'acknowledged' | 'all'>('open');
  const [kind, setKind] = useState(params.get('kind') || '');
  const [severity, setSeverity] = useState('');
  const [entity, setEntity] = useState('');
  const [days, setDays] = useState('7');
  const st = useAsync(() => api.status(), []);
  const { data, error, loading, reload } = useAsync(
    () => api.anomalies({ status: status === 'all' ? undefined : status, kind: kind || undefined, severity: severity || undefined, entity: entity || undefined, days: Number(days) }),
    [status, kind, severity, entity, days]
  );
  const ack = async (a: Anomaly) => {
    try { await api.ack(a.id, a.status === 'open'); reload(); } catch (e: any) { core.notifications.toasts.addDanger(e.message); }
  };
  const canWrite = st.data?.can_write;
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} wrap>
        <EuiFlexItem grow={false}>
          <EuiButtonGroup legend="Status" buttonSize="compressed" idSelected={status} onChange={(id) => setStatus(id as any)} options={[{ id: 'open', label: 'Open' }, { id: 'acknowledged', label: 'Acknowledged' }, { id: 'all', label: 'All' }]} />
        </EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSelect compressed value={kind} onChange={(e) => setKind(e.target.value)} options={[{ value: '', text: 'Any kind' }, ...ANOMALY_KINDS.map((k) => ({ value: k, text: ANOMALY_LABEL[k] }))]} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSelect compressed value={severity} onChange={(e) => setSeverity(e.target.value)} options={[{ value: '', text: 'Any severity' }, { value: 'high', text: 'High' }, { value: 'medium', text: 'Medium' }, { value: 'low', text: 'Low' }]} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSelect compressed value={days} onChange={(e) => setDays(e.target.value)} options={[{ value: '1', text: 'Last 24h' }, { value: '7', text: 'Last 7 days' }, { value: '30', text: 'Last 30 days' }, { value: '90', text: 'Last 90 days' }]} /></EuiFlexItem>
        <EuiFlexItem><EuiFieldSearch compressed fullWidth placeholder="Entity…" value={entity} onChange={(e) => setEntity(e.target.value)} incremental /></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiText size="xs" color="subdued">{loading ? 'Loading…' : `${data?.length ?? 0} anomalies`}</EuiText>
      <EuiSpacer size="xs" />
      <div className="socblitzUebaScroll">
        <EuiInMemoryTable
          items={data ?? []}
          loading={loading && !data}
          columns={[
            { field: 'severity', name: 'Sev', width: '85px', sortable: true, render: (s: Anomaly['severity']) => <SeverityBadge severity={s} /> },
            { field: 'entity', name: 'Entity', width: '18%', sortable: true, ...nowrapCell,
              render: (n: string, a: Anomaly) => (
                <EntityCell name={n} type={a.entity_type} icon onClick={() => history.push(`/entities/${a.entity_type}/${encodeURIComponent(n)}`)} />) },
            { field: 'kind', name: 'Kind', width: '180px', sortable: true, ...nowrapCell, render: (k: Anomaly['kind']) => {
              const v = ANOMALY_LABEL[k] ?? k;
              return <Cell title={v}>{v}</Cell>;
            } },
            { field: 'summary', name: 'What', truncateText: true },
            { field: 'timestamp', name: 'When', width: '155px', sortable: true, ...nowrapCell, render: (t: string) => <Cell>{fmtTs(t)}</Cell> },
            { field: 'status', name: 'Status', width: '165px', ...nowrapCell, render: (s: string, a: Anomaly) => s === 'open' ? <EuiHealth color="warning">open</EuiHealth> : <Cell title={`acknowledged by ${a.acknowledged_by}`}><EuiHealth color="subdued">ack by {a.acknowledged_by}</EuiHealth></Cell> },
            ...(canWrite ? [{ name: '', width: '115px', render: (a: Anomaly) => <EuiButtonEmpty size="xs" onClick={() => ack(a)}>{a.status === 'open' ? 'Acknowledge' : 'Reopen'}</EuiButtonEmpty> }] : []),
          ]}
          pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100] }}
          sorting={{ sort: { field: 'timestamp', direction: 'desc' } }}
        />
      </div>
    </>
  );
};
