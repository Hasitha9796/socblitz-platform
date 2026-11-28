import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiAccordion, EuiBadge, EuiButton, EuiButtonEmpty, EuiCallOut, EuiCodeBlock, EuiDescriptionList, EuiFlexGroup, EuiFlexItem, EuiLink, EuiPanel,
  EuiSpacer, EuiText, EuiTextArea, EuiTitle, EuiFormRow, EuiSelect, EuiHealth, EuiBasicTable,
} from '@elastic/eui';
import { Classification, CLASSIFICATION_LABEL, Incident, RESPONSE_LABEL, ResponseAction, ResponseStatus } from '../../common';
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

const RESPONSE_COLOR: Record<ResponseStatus, string> = {
  proposed: 'warning', rejected: 'default', blocked: 'default', running: 'primary', done: 'success', simulated: 'accent', skipped: 'default', failed: 'danger',
};
const RISK_COLOR: Record<string, string> = { low: 'success', medium: 'warning', high: 'danger' };
const dur = (s: number) => (!s ? 'permanent' : s >= 3600 ? `${Math.round(s / 3600)} h` : `${Math.round(s / 60)} min`);
const target = (a: ResponseAction) =>
  a.type === 'block_ip' ? `${a.ip} on ${a.agent?.name ?? '?'} (${dur(a.duration_s)})`
  : a.type === 'disable_account' ? `${a.user} on ${a.agent?.name ?? '?'} (${dur(a.duration_s)})`
  : a.agent?.name ?? '?';

const ResponsePanel = ({ inc, api, core, canWrite, onChange }: AppDeps & { inc: Incident; onChange: (i: Incident) => void }) => {
  const [busy, setBusy] = useState<string>();
  const [comment, setComment] = useState('');
  const actions = inc.response ?? [];
  if (!actions.length) return null;
  const decide = async (a: ResponseAction, d: 'approved' | 'rejected') => {
    setBusy(a.id);
    try {
      onChange(await api.decideResponse(inc.id, a.id, d, comment));
      setComment('');
      core.notifications.toasts.addSuccess(d === 'approved' ? `${RESPONSE_LABEL[a.type]} started — the result appears here and on the case` : 'Rejected');
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(undefined); }
  };
  const pending = actions.some((a) => a.status === 'proposed');
  return (
    <EuiPanel hasBorder paddingSize="m" color={pending ? 'warning' : undefined}>
      <EuiTitle size="xxs"><h3>Proposed containment</h3></EuiTitle>
      <EuiText size="xs" color="subdued"><p>Proposed by the AI investigation, checked by the engine, executed by Workflows (protected lists, kill switch and live budget apply).</p></EuiText>
      <EuiSpacer size="s" />
      {actions.map((a) => (
        <div key={a.id} style={{ borderTop: '1px solid rgba(128,128,128,0.2)', padding: '8px 0' }}>
          <EuiFlexGroup gutterSize="xs" alignItems="center" wrap responsive={false}>
            <EuiFlexItem grow={false}><b>{RESPONSE_LABEL[a.type]}</b></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiBadge color={RISK_COLOR[a.risk] ?? 'default'}>risk {a.risk}</EuiBadge></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiBadge color={RESPONSE_COLOR[a.status]}>{a.status}{a.auto ? ' (auto)' : ''}</EuiBadge></EuiFlexItem>
          </EuiFlexGroup>
          <EuiText size="xs">
            <p style={{ margin: '4px 0' }}><code>{target(a)}</code></p>
            <p style={{ margin: '4px 0' }}>{a.reason}</p>
            {a.detail && <p style={{ margin: '4px 0', opacity: 0.8 }}>{a.status === 'blocked' ? 'Not allowed: ' : ''}{a.detail}</p>}
            {a.decided_by && <p style={{ margin: '4px 0', opacity: 0.7 }}>{a.status === 'rejected' ? 'Rejected' : 'Approved'} by {a.decided_by} {fmtTs(a.decided_at)}{a.comment ? ` — ${a.comment}` : ''}{a.run_id ? ` · run ${a.run_id}` : ''}</p>}
          </EuiText>
          {a.status === 'proposed' && canWrite && (
            <EuiFlexGroup gutterSize="s" responsive={false}>
              <EuiFlexItem grow={false}><EuiButton size="s" fill color={a.risk === 'high' ? 'danger' : 'primary'} iconType="check" isLoading={busy === a.id} isDisabled={!!busy} onClick={() => decide(a, 'approved')}>Approve</EuiButton></EuiFlexItem>
              <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="cross" isDisabled={!!busy} onClick={() => decide(a, 'rejected')}>Reject</EuiButtonEmpty></EuiFlexItem>
            </EuiFlexGroup>
          )}
        </div>
      ))}
      {pending && canWrite && <EuiFormRow label="Comment (optional, saved with your decision)" fullWidth><EuiTextArea fullWidth rows={1} value={comment} onChange={(e) => setComment(e.target.value)} /></EuiFormRow>}
    </EuiPanel>
  );
};

const SIG_COLOR: Record<string, string> = { initial_access: 'danger', execution: 'danger', persistence: 'warning', privilege: 'warning', lateral: 'danger', exfiltration: 'danger', impact: 'danger', defense_evasion: 'warning', discovery: 'primary' };

const InvestigationPanel = ({ inc }: { inc: Incident }) => {
  const d = inc.investigation;
  if (!d) return null;
  return (
    <EuiPanel hasBorder paddingSize="m">
      <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false} wrap>
        <EuiFlexItem grow={false}><EuiTitle size="xxs"><h3>Deep investigation</h3></EuiTitle></EuiFlexItem>
        {d.status === 'done' && <EuiFlexItem grow={false}><EuiBadge color={d.attack_status === 'ongoing' ? 'danger' : d.attack_status === 'unsuccessful' ? 'success' : 'default'}>attack {d.attack_status}</EuiBadge></EuiFlexItem>}
        {d.status === 'done' && <EuiFlexItem grow={false}><EuiText size="xs" color="subdued">{Math.round((d.confidence ?? 0) * 100)}% confidence</EuiText></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      {d.status === 'running' && <EuiText size="s" color="subdued">Investigating since {fmtTs(d.started_at)}…</EuiText>}
      {d.status === 'failed' && <EuiCallOut size="s" color="danger" title={d.error ?? 'failed'} />}
      {d.status === 'done' && (
        <EuiText size="s">
          <h4>What happened</h4><p style={{ whiteSpace: 'pre-wrap' }}>{d.narrative}</p>
          <h4>Root cause</h4><p>{d.root_cause}</p>
          <h4>Impact</h4><p>{d.impact}</p>
          {d.scope && <p><b>Hosts:</b> {d.scope.hosts.join(', ') || '—'}<br /><b>Users:</b> {d.scope.users.join(', ') || '—'}<br /><b>IPs:</b> {d.scope.ips.join(', ') || '—'}</p>}
          {!!d.mitre?.length && <p>{d.mitre.map((m) => <EuiBadge key={m} color="hollow">{m}</EuiBadge>)}</p>}
          {!!d.open_questions?.length && <><h4>Still to check</h4><ul>{d.open_questions.map((q, i) => <li key={i}>{q}</li>)}</ul></>}
        </EuiText>
      )}
      {!!d.timeline?.length && (
        <>
          <EuiSpacer size="s" />
          <EuiTitle size="xxs"><h4>Timeline</h4></EuiTitle>
          <EuiBasicTable compressed items={d.timeline as any[]} columns={[
            { field: 'ts', name: 'Time', width: '170px', render: (t: string) => fmtTs(t) },
            { field: 'host', name: 'Host', width: '130px', truncateText: true },
            { field: 'event', name: 'Event' },
            { field: 'significance', name: '', width: '120px', render: (x: string) => (x && x !== 'context' && x !== 'other' ? <EuiBadge color={SIG_COLOR[x] ?? 'default'}>{x.replace('_', ' ')}</EuiBadge> : null) },
          ]} />
        </>
      )}
      {!!d.trace?.length && (
        <>
          <EuiSpacer size="s" />
          <EuiAccordion id="deeptrace" buttonContent={<EuiText size="xs"><b>{d.trace.length} tool calls</b></EuiText>}>
            {d.trace.map((t, i) => (
              <EuiAccordion key={i} id={`d${i}`} paddingSize="s" buttonContent={
                <EuiText size="xs"><b>{t.tool}</b> {Object.values(t.input ?? {}).filter((x) => x !== '').join(' · ')} {t.error ? <EuiBadge color="danger">error</EuiBadge> : null} <span style={{ opacity: 0.6 }}>{t.ms} ms</span></EuiText>
              }>
                <EuiCodeBlock language="json" fontSize="s" paddingSize="s" overflowHeight={300} isCopyable>{pretty(t.output)}</EuiCodeBlock>
              </EuiAccordion>
            ))}
          </EuiAccordion>
        </>
      )}
      {d.usage && <EuiText size="xs" color="subdued"><p>{d.usage.served_by ?? d.usage.model} · {d.usage.turns} turns · {(d.usage.ms / 1000).toFixed(1)} s · {usd(d.usage.cost)} · started by {d.started_by}</p></EuiText>}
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
  const [deepBusy, setDeepBusy] = useState(false);
  if (!inc) return error ? <ErrorCallout error={error} /> : <Loading />;
  const v = inc.verdict;
  const retriage = async () => {
    setBusy(true);
    try { setData(await api.retriage(inc.id)); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(false); }
  };
  const deep = async () => {
    setDeepBusy(true);
    try { setData(await api.investigate(inc.id)); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setDeepBusy(false); }
  };
  const deepRunning = deepBusy || inc.investigation?.status === 'running';
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s" wrap>
        <EuiFlexItem grow={false}><EuiButtonEmpty iconType="arrowLeft" size="s" onClick={() => history.goBack()}>Back</EuiButtonEmpty></EuiFlexItem>
        <EuiFlexItem><EuiTitle size="s"><h2>{v?.title ?? inc.rule_description}</h2></EuiTitle></EuiFlexItem>
        <EuiFlexItem grow={false}><StatusBadge status={inc.status} /></EuiFlexItem>
        <EuiFlexItem grow={false}><VerdictBadge cls={v?.classification} confidence={v?.confidence} /></EuiFlexItem>
        <EuiFlexItem grow={false}><SeverityBadge severity={v?.severity} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton size="s" iconType="refresh" isLoading={busy || inc.status === 'triaging'} isDisabled={!canWrite} onClick={retriage}>{inc.status === 'triaging' ? 'Investigating…' : 'Triage again'}</EuiButton></EuiFlexItem>
        {v && <EuiFlexItem grow={false}><EuiButton size="s" iconType="inspect" isLoading={deepRunning} isDisabled={!canWrite || inc.status === 'triaging'} onClick={deep}>{deepRunning ? 'Investigating in depth…' : inc.investigation ? 'Investigate in depth again' : 'Investigate in depth'}</EuiButton></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {inc.note && <><EuiCallOut size="s" color={inc.status === 'review' ? 'warning' : 'primary'} iconType="iInCircle" title={inc.note} /><EuiSpacer size="s" /></>}
      {inc.error && <><EuiCallOut size="s" color="danger" iconType="alert" title={inc.error} /><EuiSpacer size="s" /></>}
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem style={{ minWidth: 420 }} grow={3}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>AI triage verdict</h3></EuiTitle>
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
          {inc.investigation && <><EuiSpacer size="m" /><InvestigationPanel inc={inc} /></>}
          <EuiSpacer size="m" />
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Triage ({inc.trace?.length ?? 0} tool calls)</h3></EuiTitle>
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
          {!!inc.response?.length && <><ResponsePanel {...deps} inc={inc} onChange={setData} /><EuiSpacer size="m" /></>}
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
