import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiAccordion, EuiBadge, EuiButton, EuiButtonEmpty, EuiCallOut, EuiCodeBlock, EuiDescriptionList, EuiFlexGroup, EuiFlexItem, EuiLink, EuiPanel,
  EuiSpacer, EuiText, EuiTextArea, EuiTitle, EuiFormRow, EuiSelect, EuiHealth, EuiBasicTable,
} from '@elastic/eui';
import { Classification, CLASSIFICATION_LABEL, Incident } from '../../common';
import type { AppDeps } from './app';
import { caseUrl, ErrorCallout, fmtTs, Loading, SeverityBadge, StatusBadge, usd, useAsync, VerdictBadge } from './common';

const pretty = (s: string) => { try { return JSON.stringify(JSON.parse(s), null, 2); } catch { return s; } };

const Feedback = ({ inc, api, core, onChange }: AppDeps & { inc: Incident; onChange: (i: Incident) => void }) => {
  const [label, setLabel] = useState<Classification>(inc.feedback?.label ?? inc.verdict?.classification ?? 'false_positive');
  const [comment, setComment] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (l: Classification, c: string) => {
    setBusy(true);
    try { onChange(await api.feedback(inc.id, l, c)); core.notifications.toasts.addSuccess('Recorded — the analyst will use it on similar incidents'); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  const willEscalate = ['true_positive', 'suspicious'].includes(label) && inc.status !== 'escalated';
  const willClose = ['false_positive', 'benign'].includes(label) && inc.status !== 'closed';
  return (
    <EuiPanel hasBorder paddingSize="m">
      <EuiTitle size="xxs"><h3>Your decision</h3></EuiTitle>
      <EuiText size="xs" color="subdued"><p>Labels teach the analyst: they are shown to it on later incidents for the same rule, and a confirmed false positive closes repeats without a new investigation.</p></EuiText>
      <EuiSpacer size="s" />
      {inc.verdict && !inc.feedback && (
        <><EuiButton size="s" iconType="check" isLoading={busy} onClick={() => submit(inc.verdict!.classification, '')}>AI is right ({inc.verdict.classification.replace('_', ' ')})</EuiButton><EuiSpacer size="s" /></>
      )}
      <EuiFormRow label="Label" fullWidth>
        <EuiSelect fullWidth value={label} onChange={(e) => setLabel(e.target.value as Classification)} options={(Object.keys(CLASSIFICATION_LABEL) as Classification[]).map((k) => ({ value: k, text: CLASSIFICATION_LABEL[k] }))} />
      </EuiFormRow>
      <EuiFormRow label="Comment (shown to the AI next time)" fullWidth><EuiTextArea fullWidth rows={2} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="e.g. this host runs nightly backups at 02:00 — expected" /></EuiFormRow>
      {willEscalate && <EuiText size="xs" color="danger"><p>Saving opens a case and emails the client.</p></EuiText>}
      {willClose && <EuiText size="xs" color="subdued"><p>Saving closes the incident{inc.case ? ' (the case stays open for you to resolve)' : ''}.</p></EuiText>}
      <EuiSpacer size="s" />
      <EuiButton size="s" fill isLoading={busy} onClick={() => submit(label, comment)}>Save label</EuiButton>
    </EuiPanel>
  );
};

const EmailPanel = ({ inc, api, core, canWrite, onChange }: AppDeps & { inc: Incident; onChange: (i: Incident) => void }) => {
  const [open, setOpen] = useState(false);
  const preview = useAsync(() => (open ? api.emailPreview(inc.id) : Promise.resolve(undefined)), [open, inc.id]);
  const [busy, setBusy] = useState(false);
  const e = inc.email;
  const resend = async () => {
    setBusy(true);
    try { const r = await api.resendEmail(inc.id); onChange(r); r.email?.ok ? core.notifications.toasts.addSuccess(`Sent to ${r.email.to.join(', ')}`) : core.notifications.toasts.addDanger(r.email?.error ?? r.email?.reason ?? 'not sent'); }
    catch (x: any) { core.notifications.toasts.addDanger(x.message); } finally { setBusy(false); }
  };
  return (
    <EuiPanel hasBorder paddingSize="m">
      <EuiTitle size="xxs"><h3>Client email</h3></EuiTitle>
      <EuiSpacer size="s" />
      {!e ? <EuiText size="s" color="subdued">Not emailed.</EuiText>
        : e.ok ? <EuiHealth color="success">Sent {fmtTs(e.at)} to {e.to.join(', ')}</EuiHealth>
        : e.reason ? <EuiHealth color="subdued">Not sent: {e.reason}</EuiHealth>
        : <EuiHealth color="danger">Failed: {e.error}</EuiHealth>}
      {e?.subject && <EuiText size="xs" color="subdued"><p>“{e.subject}”</p></EuiText>}
      <EuiSpacer size="s" />
      <EuiFlexGroup gutterSize="s" wrap>
        <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="eye" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Preview'}</EuiButtonEmpty></EuiFlexItem>
        {inc.status === 'escalated' && <EuiFlexItem grow={false}><EuiButton size="s" iconType="email" isDisabled={!canWrite} isLoading={busy} onClick={resend}>{e?.ok ? 'Send again' : 'Send now'}</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      {open && preview.data && (
        <>
          <EuiSpacer size="s" />
          <EuiText size="xs"><p><b>To:</b> {preview.data.to.join(', ') || '— (no client address)'}{preview.data.cc.length ? <> · <b>Cc:</b> {preview.data.cc.join(', ')}</> : null}<br /><b>Subject:</b> {preview.data.subject}</p></EuiText>
          <iframe title="Email preview" sandbox="" srcDoc={preview.data.html} style={{ width: '100%', height: 520, border: '1px solid rgba(128,128,128,0.3)', borderRadius: 4, background: '#fff' }} />
        </>
      )}
      <ErrorCallout error={preview.error} />
    </EuiPanel>
  );
};

export const IncidentPage = (deps: AppDeps & { id: string }) => {
  const { api, core, id, canWrite } = deps;
  const history = useHistory();
  const { data: inc, error, setData } = useAsync(() => api.incident(id), [id], { intervalMs: 10000 });
  const [busy, setBusy] = useState(false);
  if (!inc) return error ? <ErrorCallout error={error} /> : <Loading />;
  const v = inc.verdict;
  const retriage = async () => {
    setBusy(true);
    try { setData(await api.retriage(inc.id)); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" wrap>
        <EuiFlexItem grow={false}><EuiButtonEmpty iconType="arrowLeft" size="s" onClick={() => history.goBack()}>Back</EuiButtonEmpty></EuiFlexItem>
        <EuiFlexItem><EuiTitle size="s"><h2>{v?.title ?? inc.rule_description}</h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><StatusBadge status={inc.status} /></EuiFlexItem>
        <EuiFlexItem grow={false}><VerdictBadge cls={v?.classification} confidence={v?.confidence} /></EuiFlexItem>
        <EuiFlexItem grow={false}><SeverityBadge severity={v?.severity} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" isLoading={busy || inc.status === 'triaging'} isDisabled={!canWrite} onClick={retriage}>{inc.status === 'triaging' ? 'Investigating…' : 'Investigate again'}</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {inc.note && <><EuiCallOut size="s" color={inc.status === 'review' ? 'warning' : 'primary'} iconType="iInCircle" title={inc.note} /><EuiSpacer size="s" /></>}
      {inc.error && <><EuiCallOut size="s" color="danger" iconType="alert" title={inc.error} /><EuiSpacer size="s" /></>}
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem style={{ minWidth: 420 }} grow={3}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>AI verdict</h3></EuiTitle>
            <EuiSpacer size="s" />
            {!v ? <EuiText size="s" color="subdued">{inc.status === 'triaging' ? 'Investigating…' : inc.status === 'queued' ? 'Waiting in the queue.' : 'No verdict.'}</EuiText> : (
              <EuiText size="s">
                {inc.precedent && <p><EuiBadge color="hollow">by precedent</EuiBadge> repeats the decision on <EuiLink onClick={() => history.push(`/incidents/${inc.precedent!.incident_id}`)}>incident {inc.precedent.incident_id}</EuiLink> ({inc.precedent.by === 'human' ? 'confirmed by an analyst' : 'AI'})</p>}
                <h4>Summary</h4><p>{v.summary}</p>
                <h4>Reasoning</h4><p style={{ whiteSpace: 'pre-wrap' }}>{v.reasoning}</p>
                {v.client_summary && <><h4>For the client</h4><p>{v.client_summary}</p></>}
                {v.recommended_actions.length > 0 && <><h4>Recommended actions</h4><ol>{v.recommended_actions.map((a, i) => <li key={i}>{a}</li>)}</ol></>}
                {v.tuning_suggestion && <><h4>Tuning suggestion</h4><p>{v.tuning_suggestion}</p></>}
                {(v.mitre.length > 0 || v.iocs.length > 0) && (
                  <p>{v.mitre.map((m) => <EuiBadge key={m} color="hollow">{m}</EuiBadge>)} {v.iocs.map((i) => <EuiBadge key={`${i.type}:${i.value}`} color="default">{i.type}: {i.value}</EuiBadge>)}</p>
                )}
              </EuiText>
            )}
          </EuiPanel>
          <EuiSpacer size="m" />
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Investigation ({inc.trace?.length ?? 0} tool calls)</h3></EuiTitle>
            <EuiSpacer size="s" />
            {(inc.trace ?? []).map((t, i) => (
              <EuiAccordion key={i} id={`t${i}`} paddingSize="s" buttonContent={
                <EuiText size="xs"><b>{t.tool}</b> {Object.values(t.input ?? {}).filter((x) => x !== '').join(' · ')} {t.error ? <EuiBadge color="danger">error</EuiBadge> : null} <span style={{ opacity: 0.6 }}>{t.ms} ms</span></EuiText>
              }>
                <EuiCodeBlock language="json" fontSize="s" paddingSize="s" overflowHeight={300} isCopyable>{pretty(t.output)}</EuiCodeBlock>
              </EuiAccordion>
            ))}
            {!inc.trace?.length && <EuiText size="s" color="subdued">No tools were called.</EuiText>}
            {inc.usage && (
              <EuiText size="xs" color="subdued"><p>
                {inc.usage.served_by ?? inc.usage.model}{inc.usage.served_by && inc.usage.served_by !== inc.usage.model ? ` (fallback from ${inc.usage.model})` : ''} · {inc.usage.turns} turns · {(inc.usage.ms / 1000).toFixed(1)} s ·
                {' '}{inc.usage.input_tokens + inc.usage.cache_read_tokens + inc.usage.cache_write_tokens} in ({inc.usage.cache_read_tokens} cached) / {inc.usage.output_tokens} out tokens · {usd(inc.usage.cost)}
              </p></EuiText>
            )}
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 320 }} grow={2}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Incident</h3></EuiTitle>
            <EuiSpacer size="s" />
            <EuiDescriptionList compressed type="column" listItems={[
              { title: 'Rule', description: `${inc.rule_id} (level ${inc.rule_level}) ${inc.rule_description}` },
              { title: 'Agent', description: `${inc.agent.name} (${inc.agent.id}${inc.agent.ip ? `, ${inc.agent.ip}` : ''})` },
              { title: 'Client', description: inc.client ?? 'not mapped' },
              { title: 'Entity', description: inc.entity?.value ? `${inc.entity.type} ${inc.entity.value}` : '—' },
              { title: 'Alerts', description: `${inc.alert_count} · ${fmtTs(inc.first_seen)} → ${fmtTs(inc.last_seen)}` },
              { title: 'Case', description: inc.case ? <EuiLink href={caseUrl(core, inc.case.id)}>{inc.case.case_number ?? inc.case.id}{inc.case.reused ? ' (existing)' : ''}</EuiLink> : '—' },
              { title: 'Decided by', description: inc.decided_by ?? '—' },
              { title: 'Analyst label', description: inc.feedback ? `${inc.feedback.label.replace('_', ' ')} by ${inc.feedback.by}${inc.feedback.comment ? ` — ${inc.feedback.comment}` : ''}` : '—' },
            ]} />
          </EuiPanel>
          <EuiSpacer size="m" />
          <EmailPanel {...deps} inc={inc} onChange={setData} />
          <EuiSpacer size="m" />
          {canWrite && <Feedback {...deps} inc={inc} onChange={setData} />}
          <EuiSpacer size="m" />
          <EuiPanel hasBorder paddingSize="m">
            <EuiAccordion id="alerts" buttonContent={<EuiTitle size="xxs"><h3>Alerts ({inc.alerts.length} of {inc.alert_count})</h3></EuiTitle>}>
              <EuiBasicTable compressed items={inc.alerts.slice().reverse() as any[]} columns={[
                { field: 'timestamp', name: 'Time', render: (t: string) => fmtTs(t) },
                { field: 'level', name: 'Level', width: '60px' },
                { field: 'id', name: 'Id', truncateText: true },
              ]} />
            </EuiAccordion>
            <EuiSpacer size="s" />
            <EuiAccordion id="sample" buttonContent={<EuiTitle size="xxs"><h3>First alert</h3></EuiTitle>}>
              <EuiCodeBlock language="json" fontSize="s" paddingSize="s" overflowHeight={400} isCopyable>{JSON.stringify(inc.sample, null, 2)}</EuiCodeBlock>
            </EuiAccordion>
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
    </>
  );
};
