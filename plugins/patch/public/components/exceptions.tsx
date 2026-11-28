import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import { EuiBadge, EuiFilterButton, EuiFilterGroup, EuiFlexGroup, EuiFlexItem, EuiInMemoryTable, EuiLink, EuiSpacer, EuiText, EuiHealth } from '@elastic/eui';
import { EXCEPTION_LABEL, ExceptionType, FindingException, exceptionActive } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, fmtDate, fmtTs, useAsync } from './common';

export const ExceptionsPage = ({ api, core }: AppDeps) => {
  const history = useHistory();
  const { data, error, loading, reload } = useAsync(() => api.exceptions(), []);
  const { data: status } = useAsync(() => api.status(), []);
  const [show, setShow] = useState<'active' | 'expired' | 'all'>('active');
  const items = (data ?? []).filter((e) => show === 'all' || (show === 'active' ? exceptionActive(e) : !exceptionActive(e)));
  const revoke = async (e: FindingException) => {
    if (!window.confirm(`Revoke the ${EXCEPTION_LABEL[e.type].toLowerCase()} for ${e.cve} on ${e.agent_name ?? 'all hosts'}? The finding counts again from the next sync.`)) return;
    try { await api.removeException(e.id); core.notifications.toasts.addSuccess('Exception revoked'); reload(); } catch (err: any) { core.notifications.toasts.addDanger(err.message); }
  };
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s">
        <EuiFlexItem><EuiText size="s" color="subdued">Risk acceptances, false positives and mitigations. Excepted findings stop counting toward SLA, compliance and risk; acceptances expire (and alert when they do) so nothing is accepted forever by accident. Add them from a CVE, a host or a selection on the Vulnerabilities tab.</EuiText></EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFilterGroup>
            {(['active', 'expired', 'all'] as const).map((s) => <EuiFilterButton key={s} hasActiveFilters={show === s} onClick={() => setShow(s)}>{s}</EuiFilterButton>)}
          </EuiFilterGroup>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      {!data && loading ? <Loading /> : (
        <EuiInMemoryTable<FindingException>
          items={items} tableLayout="auto" pagination={{ initialPageSize: 50, pageSizeOptions: [25, 50, 100] }} search={{ box: { incremental: true, placeholder: 'CVE, host, reason, who…' } }}
          sorting={{ sort: { field: 'created_at', direction: 'desc' } }}
          columns={[
            { field: 'cve', name: 'CVE', sortable: true, render: (c: string) => <EuiLink onClick={() => history.push(`/cves/${encodeURIComponent(c)}`)}>{c}</EuiLink> },
            { field: 'type', name: 'Decision', sortable: true, render: (t: ExceptionType) => <EuiBadge color={t === 'false_positive' ? 'hollow' : t === 'mitigated' ? 'primary' : 'warning'}>{EXCEPTION_LABEL[t]}</EuiBadge> },
            { field: 'agent_name', name: 'Scope', render: (n: string | undefined, e: FindingException) => (e.agent_id ? <EuiLink onClick={() => history.push(`/hosts/${encodeURIComponent(e.agent_id!)}`)}>{n ?? e.agent_id}</EuiLink> : 'all hosts') + (e.package ? ` · ${e.package}` : '') },
            { field: 'reason', name: 'Justification', truncateText: true },
            { field: 'created_by', name: 'By', sortable: true },
            { field: 'created_at', name: 'Recorded', sortable: true, render: (d: string) => fmtTs(d) },
            { field: 'expires_at', name: 'Expires', sortable: true, render: (d: string | undefined, e: FindingException) => (!d ? 'never' : exceptionActive(e) ? (Date.parse(d) - Date.now() < 7 * 86400000 ? <EuiHealth color="warning">{fmtDate(d)}</EuiHealth> : fmtDate(d)) : <EuiHealth color="danger">expired {fmtDate(d)}</EuiHealth>) },
            ...(status?.can_write ? [{ name: '', width: '60px', actions: [{ name: 'Revoke', description: 'Revoke this exception', icon: 'trash' as const, type: 'icon' as const, color: 'danger' as const, onClick: revoke }] }] : []),
          ]}
        />
      )}
    </>
  );
};
