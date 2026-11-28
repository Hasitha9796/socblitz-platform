import React from 'react';
import { useHistory } from 'react-router-dom';
import { EuiBadge, EuiBasicTable, EuiButton, EuiCallOut, EuiFlexGroup, EuiFlexItem, EuiHealth, EuiLink, EuiPanel, EuiSpacer, EuiText, EuiTitle } from '@elastic/eui';
import type { Incident } from '../../common';
import { MANUAL_MINUTES_PER_INCIDENT } from '../../common';
import type { StatusWithAccess } from '../services/api';
import type { AppDeps } from './app';
import { ago, DayBars, ErrorCallout, fmtMinutes, Loading, StatPanel, StatusBadge, usd, useAsync, VerdictBadge, SeverityBadge } from './common';

export const incidentColumns = (history: any) => [
  { name: 'Last seen', width: '140px', render: (i: Incident) => <EuiLink onClick={() => history.push(`/incidents/${i.id}`)}>{ago(i.last_seen)}</EuiLink> },
  { name: 'Incident', truncateText: true, render: (i: Incident) => (
    <EuiText size="xs"><EuiLink onClick={() => history.push(`/incidents/${i.id}`)}><b>{i.verdict?.title ?? i.rule_description}</b></EuiLink><br />
      <span style={{ opacity: 0.7 }}>rule {i.rule_id} L{i.rule_level} · {i.agent.name}{i.entity?.value ? ` · ${i.entity.value}` : ''}</span></EuiText>
  ) },
  { name: 'Client', width: '120px', truncateText: true, render: (i: Incident) => i.client ?? <EuiText size="xs" color="subdued">unmapped</EuiText> },
  { name: 'Alerts', width: '70px', render: (i: Incident) => i.alert_count },
  { name: 'Verdict', width: '160px', render: (i: Incident) => <VerdictBadge cls={i.verdict?.classification} confidence={i.precedent ? undefined : i.verdict?.confidence} /> },
  { name: 'Severity', width: '100px', render: (i: Incident) => <SeverityBadge severity={i.verdict?.severity} /> },
  { name: 'Status', width: '120px', render: (i: Incident) => <StatusBadge status={i.status} /> },
  { name: 'Outcome', width: '170px', truncateText: true, render: (i: Incident) => (
    <EuiText size="xs">
      {i.response_pending ? <><EuiBadge color="warning">{i.response_pending} to approve</EuiBadge> </> : null}
      {i.case?.case_number ? `case ${i.case.case_number}` : ''}{i.email?.ok ? ' · emailed' : ''}{i.precedent ? 'by precedent' : ''}{i.feedback ? ` · ${i.feedback.by}: ${i.feedback.label.replace('_', ' ')}` : ''}
    </EuiText>
  ) },
];

export const OverviewPage = ({ api, status }: AppDeps & { status?: StatusWithAccess }) => {
  const history = useHistory();
  const { data, error } = useAsync(() => api.overview(), [], { intervalMs: 20000 });
  if (!data) return error ? <ErrorCallout error={error} /> : <Loading />;
  const s = status;
  const agree = data.agreement;
  return (
    <>
      {s && !s.configured && (
        <><EuiCallOut color="primary" iconType="iInCircle" title="Set up the AI analyst">
          <p>Add an Anthropic API key, map agents to clients (for emails), configure SMTP in Case Management › Settings, then switch the analyst on. Start in <b>shadow mode</b> to compare its decisions with your analysts before letting it act.</p>
          <EuiButton size="s" onClick={() => history.push('/settings')}>Open settings</EuiButton>
        </EuiCallOut><EuiSpacer size="m" /></>
      )}
      {data.review > 0 && (
        <><EuiCallOut color="warning" iconType="help" title={`${data.review} incident(s) need a human decision`}>
          <EuiButton size="s" color="warning" onClick={() => history.push('/review')}>Open review queue</EuiButton>
        </EuiCallOut><EuiSpacer size="m" /></>
      )}
      {data.response_pending > 0 && (
        <><EuiCallOut color="danger" iconType="securityApp" title={`${data.response_pending} containment action(s) proposed by the AI are waiting for approval`}>
          <EuiButton size="s" color="danger" onClick={() => history.push('/approvals')}>Open approvals</EuiButton>
        </EuiCallOut><EuiSpacer size="m" /></>
      )}
      <EuiFlexGroup gutterSize="m" wrap>
        <StatPanel title="Incidents (24 h)" value={data.incidents_24h} sub={`from ${data.alerts_24h} alerts`} onClick={() => history.push('/incidents')} />
        <StatPanel title="Closed by AI (24 h)" value={data.closed_24h} color="success" sub={`${data.precedent_24h} by precedent`} />
        <StatPanel title="Escalated (24 h)" value={data.escalated_24h} color={data.escalated_24h ? 'danger' : undefined} sub={`${data.emails_24h} client emails`} />
        <StatPanel title="Needs review" value={data.review} color={data.review ? 'warning' : undefined} sub={`${data.queued} queued`} onClick={() => history.push('/review')} />
        <StatPanel title="Investigated in depth (24 h)" value={data.investigations_24h} sub={`${data.response_executed_24h} action(s) executed · ${data.response_pending} waiting`} onClick={() => history.push('/approvals')} />
        <StatPanel title="Analyst time saved (7 d)" value={fmtMinutes(data.minutes_saved_7d)} sub={`${MANUAL_MINUTES_PER_INCIDENT} min per handled incident`} />
        <StatPanel title="AI cost" value={usd(data.cost_24h)} sub={`24 h · ${usd(data.cost_7d)} in 7 d`} />
        <StatPanel title="Agreement with analysts" value={agree ? `${Math.round((agree.agreed / agree.reviewed) * 100)}%` : '—'} sub={agree ? `${agree.agreed} of ${agree.reviewed} reviewed` : 'label incidents to measure'} />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem grow={false} style={{ minWidth: 300 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Incidents per day</h3></EuiTitle>
            <EuiSpacer size="s" />
            <DayBars data={data.per_day} />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 320 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Top rules (7 d)</h3></EuiTitle>
            <EuiBasicTable items={data.by_rule} columns={[
              { name: 'Rule', truncateText: true, render: (r: any) => <EuiLink onClick={() => history.push(`/incidents?search=${encodeURIComponent(r.rule_id)}`)}>{r.rule_id} {r.description}</EuiLink> },
              { field: 'incidents', name: 'Incidents', width: '80px' },
              { field: 'closed', name: 'Closed', width: '70px' },
              { field: 'escalated', name: 'Escalated', width: '80px' },
            ]} noItemsMessage="No incidents yet" />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={false} style={{ minWidth: 280 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Engine</h3></EuiTitle>
            <EuiSpacer size="s" />
            {s && (
              <EuiText size="s">
                <EuiHealth color={!s.enabled ? 'subdued' : s.started ? 'success' : 'warning'}>{!s.enabled ? 'off' : s.started ? `running (${s.mode})` : 'starting'}{s.scheduler ? '' : ' — scheduler off on this node'}</EuiHealth><br />
                <EuiHealth color={s.configured ? 'success' : 'danger'}>Anthropic API key {s.configured ? 'set' : 'missing'}</EuiHealth><br />
                <EuiHealth color={s.cases.ok ? 'success' : 'danger'}>Case Management {s.cases.ok ? 'ok' : s.cases.error}</EuiHealth><br />
                <EuiHealth color={s.smtp.ok ? 'success' : 'warning'}>Email {s.smtp.ok ? 'ok' : s.smtp.error}</EuiHealth><br />
                <EuiHealth color={s.manager.ok ? 'success' : 'danger'}>Wazuh API {s.manager.ok ? 'ok' : s.manager.error}</EuiHealth><br />
                <EuiHealth color={s.workflows?.ok ? 'success' : 'warning'}>Response via Workflows {s.workflows?.ok ? 'ok' : s.workflows?.error ?? 'unknown'}</EuiHealth><br />
                <EuiText size="xs" color="subdued">
                  {s.running} investigating · {s.queue} queued · {s.triaged_last_hour} in the last hour · {usd(s.spend_today)} today<br />
                  {s.alerts_pattern} · last poll {ago(s.last_poll_at)}{s.last_poll_error ? ` · ${s.last_poll_error}` : ''}
                </EuiText>
              </EuiText>
            )}
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiPanel hasBorder paddingSize="m">
        <EuiTitle size="xxs"><h3>Latest decisions</h3></EuiTitle>
        <EuiBasicTable items={data.recent} columns={incidentColumns(history)} noItemsMessage="No decisions yet" />
      </EuiPanel>
    </>
  );
};
