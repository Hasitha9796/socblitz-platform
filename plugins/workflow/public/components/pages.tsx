import React, { useEffect, useState } from 'react';
import { useHistory, useLocation } from 'react-router-dom';
import {
  EuiFlexGroup, EuiFlexItem, EuiPanel, EuiTitle, EuiSpacer, EuiBasicTable, EuiText, EuiLink, EuiCallOut, EuiButton, EuiEmptyPrompt, EuiSelect, EuiForm, EuiFormRow,
  EuiFieldText, EuiFieldNumber, EuiTextArea, EuiSwitch, EuiDescribedFormGroup, EuiHealth, EuiFieldPassword, EuiBadge, EuiDescriptionList, EuiButtonEmpty,
} from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import { Run, SECRET_MASK, WorkflowSettings } from '../../common';
import type { SettingsView, StatusWithAccess, WorkflowApi } from '../services/api';
import { ago, DayBars, duration, ErrorCallout, fmtTs, Loading, ModeBadge, RunStatusBadge, StatPanel, until, useAsync } from './common';
import { ApprovalPanel, RunView, useLiveRun } from './run_view';

const fmtMinutes = (m: number) => (m >= 120 ? `${(m / 60).toFixed(1)} h` : `${Math.round(m)} min`);
const fmtSecs = (s?: number) => (s === undefined ? '—' : s < 90 ? `${s}s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`);

const runColumns = (history: any) => [
  { name: 'Started', width: '150px', render: (r: Run) => <EuiLink onClick={() => history.push(`/runs/${r.id}`)}>{fmtTs(r.started_at)}</EuiLink> },
  { field: 'workflow_name', name: 'Workflow', truncateText: true },
  { name: 'Trigger', truncateText: true, render: (r: Run) => (r.trigger.rule_id ? <EuiText size="xs">{r.trigger.rule_id} · {r.trigger.agent ?? ''} — {r.trigger.rule_description}</EuiText> : <EuiText size="xs">{r.trigger.kind}</EuiText>) },
  { name: 'Status', width: '120px', render: (r: Run) => <RunStatusBadge status={r.status} /> },
  { name: 'Mode', width: '100px', render: (r: Run) => (r.trigger.kind === 'test' ? <EuiBadge color="hollow">test</EuiBadge> : <ModeBadge mode={r.containment} />) },
  { name: 'Containment', width: '110px', render: (r: Run) => (r.actions_live ? <EuiBadge color="danger">{r.actions_live} live</EuiBadge> : r.actions_simulated ? `${r.actions_simulated} simulated` : '—') },
  { name: 'Case', width: '120px', render: (r: Run) => r.case?.case_number ?? '—' },
  { name: 'Duration', width: '80px', render: (r: Run) => duration(r.started_at, r.finished_at) },
];

// ------------------------------------------------------------ overview

export const OverviewPage = ({ api }: { api: WorkflowApi; core: CoreStart }) => {
  const history = useHistory();
  const { data, error } = useAsync(() => api.overview(), [], { intervalMs: 20000 });
  const st = useAsync(() => api.status(), [], { intervalMs: 30000 });
  if (!data) return error ? <ErrorCallout error={error} /> : <Loading />;
  const s: StatusWithAccess | undefined = st.data;
  return (
    <>
      {s?.paused && <><EuiCallOut color="danger" iconType="pause" title="Automation is PAUSED (kill switch). No new runs start; waiting runs stay parked." /><EuiSpacer size="m" /></>}
      {data.awaiting_approval > 0 && (
        <><EuiCallOut color="warning" iconType="clock" title={`${data.awaiting_approval} run(s) waiting for an analyst decision`}><EuiButton size="s" color="warning" onClick={() => history.push('/approvals')}>Open approvals</EuiButton></EuiCallOut><EuiSpacer size="m" /></>
      )}
      <EuiFlexGroup gutterSize="m" wrap>
        <StatPanel title="Workflows enabled" value={`${data.enabled} / ${data.workflows}`} sub={`${data.live} in LIVE mode`} onClick={() => history.push('/workflows')} />
        <StatPanel title="Runs (24 h)" value={data.runs_24h} sub={`${data.runs_7d} in 7 days · ${data.failed_24h} failed`} onClick={() => history.push('/runs')} />
        <StatPanel title="Awaiting approval" value={data.awaiting_approval} color={data.awaiting_approval ? 'warning' : undefined} onClick={() => history.push('/approvals')} />
        <StatPanel title="Containment (24 h)" value={data.actions_live_24h} sub={`${data.actions_simulated_24h} simulated`} color={data.actions_live_24h ? 'danger' : undefined} />
        <StatPanel title="Cases opened (7 d)" value={data.cases_opened_7d} />
        <StatPanel title="Analyst time saved (7 d)" value={fmtMinutes(data.minutes_saved_7d)} sub="sum of per-run estimates" />
        <StatPanel title="Median time to contain" value={fmtSecs(data.median_seconds_to_contain)} sub="alert → first containment" />
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem grow={false} style={{ minWidth: 300 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Runs per day</h3></EuiTitle>
            <EuiSpacer size="s" />
            <DayBars data={data.per_day} label="Workflow runs per day, last 7 days" />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={{ minWidth: 300 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>By workflow (7 d)</h3></EuiTitle>
            <EuiBasicTable items={data.by_workflow} columns={[
              { name: 'Workflow', render: (w: any) => <EuiLink onClick={() => history.push(`/workflows/${w.id}`)}>{w.name}</EuiLink> },
              { field: 'runs', name: 'Runs', width: '70px' },
              { field: 'failed', name: 'Failed', width: '70px' },
            ]} noItemsMessage="No runs yet" />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={false} style={{ minWidth: 280 }}>
          <EuiPanel hasBorder paddingSize="m">
            <EuiTitle size="xxs"><h3>Engine</h3></EuiTitle>
            <EuiSpacer size="s" />
            {s && (
              <EuiText size="s">
                <EuiHealth color={s.paused ? 'danger' : s.started ? 'success' : 'subdued'}>{s.paused ? 'paused' : s.started ? 'running' : 'starting'}{s.scheduler ? '' : ' (scheduler off on this node)'}</EuiHealth><br />
                <EuiHealth color={s.manager.ok ? 'success' : 'danger'}>Wazuh API {s.manager.ok ? 'ok' : s.manager.error}</EuiHealth><br />
                <EuiHealth color={s.cases.ok ? 'success' : 'warning'}>Case Management {s.cases.ok ? 'ok' : 'not reachable'}</EuiHealth><br />
                <EuiHealth color={s.forensics ? 'success' : 'warning'}>Digital Forensics {s.forensics ? 'ok' : 'not configured'}</EuiHealth><br />
                <EuiText size="xs" color="subdued">Alerts {s.alerts_pattern} · last poll {ago(s.last_poll_at)}{s.last_poll_error ? ` · ${s.last_poll_error}` : ''}</EuiText>
              </EuiText>
            )}
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiPanel hasBorder paddingSize="m">
        <EuiTitle size="xxs"><h3>Recent runs</h3></EuiTitle>
        <EuiBasicTable items={data.recent} columns={runColumns(history)} noItemsMessage="No runs yet — enable a workflow or test one on a past alert." />
      </EuiPanel>
    </>
  );
};

// ------------------------------------------------------------ runs

export const RunsPage = ({ api }: { api: WorkflowApi }) => {
  const history = useHistory();
  const loc = useLocation();
  const wf = new URLSearchParams(loc.search).get('workflow') ?? undefined;
  const [status, setStatus] = useState('');
  const [kind, setKind] = useState('alert,manual');
  const [page, setPage] = useState(0);
  const size = 25;
  const { data, error, loading } = useAsync(() => api.runs({ workflow_id: wf, status: status || undefined, kind: kind || undefined, size, from: page * size }), [wf, status, kind, page], { intervalMs: 10000 });
  return (
    <>
      <EuiFlexGroup gutterSize="s" alignItems="center" wrap>
        <EuiFlexItem grow={false}><EuiSelect compressed prepend="Status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }} options={[
          { value: '', text: 'any' }, { value: 'awaiting_approval', text: 'needs approval' }, { value: 'running,waiting', text: 'running / waiting' }, { value: 'success', text: 'done' }, { value: 'failed', text: 'failed' }, { value: 'cancelled', text: 'cancelled' },
        ]} /></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiSelect compressed prepend="Kind" value={kind} onChange={(e) => { setKind(e.target.value); setPage(0); }} options={[
          { value: 'alert,manual', text: 'real (alert + manual)' }, { value: 'test', text: 'tests' }, { value: '', text: 'all' },
        ]} /></EuiFlexItem>
        {wf && <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="cross" onClick={() => history.push('/runs')}>workflow filter</EuiButtonEmpty></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <ErrorCallout error={error} />
      <EuiBasicTable
        loading={loading && !data}
        items={data?.items ?? []}
        columns={runColumns(history)}
        pagination={{ pageIndex: page, pageSize: size, totalItemCount: data?.total ?? 0, hidePerPageOptions: true }}
        onChange={({ page: p }: any) => p && setPage(p.index)}
        noItemsMessage="No runs"
      />
    </>
  );
};

export const RunPage = ({ api, core, id, canWrite }: { api: WorkflowApi; core: CoreStart; id: string; canWrite: boolean }) => {
  const history = useHistory();
  const { run, setRun, error } = useLiveRun(api, id);
  if (!run) return error ? <ErrorCallout error={error} /> : <Loading />;
  return (
    <>
      <EuiFlexGroup alignItems="center" gutterSize="s">
        <EuiFlexItem grow={false}><EuiButtonEmpty iconType="arrowLeft" size="s" onClick={() => history.push('/runs')}>Runs</EuiButtonEmpty></EuiFlexItem>
        <EuiFlexItem><EuiTitle size="s"><h2>{run.workflow_name}</h2></EuiTitle></EuiFlexItem>
        {!run.workflow_id.startsWith('adhoc:') && <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="pencil" onClick={() => history.push(`/workflows/${run.workflow_id}`)}>Open workflow</EuiButtonEmpty></EuiFlexItem>}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <RunView run={run} api={api} core={core} canWrite={canWrite} onChange={(r) => r && setRun(r)} />
    </>
  );
};

// ------------------------------------------------------------ approvals

export const ApprovalsPage = ({ api, canWrite }: { api: WorkflowApi; canWrite: boolean }) => {
  const history = useHistory();
  const { data, error, reload } = useAsync(() => api.approvals(), [], { intervalMs: 8000 });
  if (!data) return error ? <ErrorCallout error={error} /> : <Loading />;
  if (!data.length) return <EuiEmptyPrompt iconType="check" title={<h2>Nothing waiting</h2>} body={<p>Runs that reach an approval step show up here — and as Wazuh alert 100404.</p>} />;
  return (
    <>
      {data.map((r) => (
        <div key={r.id}>
          <ApprovalPanel run={r} api={api} canWrite={canWrite} onDone={() => reload()} />
          <EuiPanel hasBorder={false} paddingSize="s">
            <EuiDescriptionList compressed type="column" listItems={[
              { title: 'Alert', description: `${r.trigger.rule_id ?? ''} · ${r.trigger.rule_description ?? ''}` },
              { title: 'Agent / source', description: `${r.alert?.agent?.name ?? '—'} · ${r.alert?.data?.srcip ?? r.alert?.data?.win?.eventdata?.ipAddress ?? '—'}` },
              { title: 'Done so far', description: r.results.filter((x) => x.status !== 'awaiting_approval').map((x) => x.name).join(' → ') || '—' },
              { title: 'Times out', description: `${until(r.pending?.expires_at)} (${fmtTs(r.pending?.expires_at)})` },
            ]} />
            <EuiLink onClick={() => history.push(`/runs/${r.id}`)}>Open run{r.case?.case_number ? ` · case ${r.case.case_number}` : ''}</EuiLink>
          </EuiPanel>
          <EuiSpacer size="l" />
        </div>
      ))}
    </>
  );
};

// ------------------------------------------------------------ settings

export const SettingsPage = ({ api, core, canWrite }: { api: WorkflowApi; core: CoreStart; canWrite: boolean }) => {
  const { data, error, setData } = useAsync(() => api.settings(), []);
  const [form, setForm] = useState<SettingsView>();
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string>();
  useEffect(() => { if (data) setForm(data); }, [data]);
  if (!form) return error ? <ErrorCallout error={error} /> : <Loading />;
  const set = (patch: Partial<SettingsView>) => setForm({ ...form, ...patch });
  const lines = (k: 'protected_ips' | 'protected_accounts' | 'protected_agents') => (
    <EuiTextArea fullWidth rows={4} value={(form[k] ?? []).join('\n')} onChange={(e) => set({ [k]: e.target.value.split('\n') } as any)} disabled={!canWrite} />
  );
  const secret = (k: keyof WorkflowSettings, label: string, help?: string) => (
    <EuiFormRow label={label} helpText={help} fullWidth>
      <EuiFieldPassword fullWidth type="dual" value={String(form[k] ?? '')} onChange={(e) => set({ [k]: e.target.value } as any)} disabled={!canWrite} placeholder={form[k] === SECRET_MASK ? 'set' : 'not set'} />
    </EuiFormRow>
  );
  const save = async (override?: Partial<WorkflowSettings>) => {
    setSaving(true);
    setErr(undefined);
    try {
      const body: any = { ...form, ...(override ?? {}) };
      for (const k of ['protected_ips', 'protected_accounts', 'protected_agents']) body[k] = (body[k] ?? []).map((x: string) => x.trim()).filter(Boolean);
      delete body.case_mode;
      const s = await api.saveSettings(body);
      setData({ ...(s as any), case_mode: form.case_mode });
      core.notifications.toasts.addSuccess('Settings saved');
    } catch (e: any) { setErr(e.message); } finally { setSaving(false); }
  };
  return (
    <EuiForm component="form" onSubmit={(e: React.FormEvent) => { e.preventDefault(); save(); }}>
      <ErrorCallout error={err} />
      <EuiPanel hasBorder paddingSize="m" color={form.paused ? 'danger' : undefined}>
        <EuiFlexGroup alignItems="center">
          <EuiFlexItem>
            <EuiTitle size="xs"><h3>Kill switch</h3></EuiTitle>
            <EuiText size="s" color="subdued"><p>Pause all automation at once: no new runs start and waiting runs stay parked until resumed. Tests still work. Recorded as Wazuh alert 100408.</p></EuiText>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButton fill color={form.paused ? 'success' : 'danger'} iconType={form.paused ? 'play' : 'pause'} isDisabled={!canWrite} isLoading={saving} onClick={() => save({ paused: !form.paused })}>
              {form.paused ? 'Resume automation' : 'Pause all automation'}
            </EuiButton>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer />
      <EuiDescribedFormGroup title={<h3>Safety rails</h3>} description={<p>Containment steps refuse these targets in every mode — they are reported as <em>skipped: protected</em>. Defaults cover private ranges, the manager and service accounts.</p>}>
        <EuiFormRow label="Protected IPs / CIDRs" helpText="One per line. Never blocked." fullWidth>{lines('protected_ips')}</EuiFormRow>
        <EuiFormRow label="Protected accounts" helpText="Never disabled (matched without DOMAIN\ or @domain)." fullWidth>{lines('protected_accounts')}</EuiFormRow>
        <EuiFormRow label="Protected agents" helpText="Agent ids or names never isolated, account-disabled or targeted by custom active response. IP blocks are still allowed on them (governed by protected IPs)." fullWidth>{lines('protected_agents')}</EuiFormRow>
        <EuiFormRow label="Live containment actions per hour (all workflows)" helpText="Beyond this, live containment steps fail instead of executing." fullWidth>
          <EuiFieldNumber value={form.max_live_actions_per_hour} min={0} onChange={(e) => set({ max_live_actions_per_hour: Number(e.target.value) })} disabled={!canWrite} />
        </EuiFormRow>
        <EuiFormRow label="Runs per workflow per hour" fullWidth>
          <EuiFieldNumber value={form.max_runs_per_hour} min={1} onChange={(e) => set({ max_runs_per_hour: Number(e.target.value) })} disabled={!canWrite} />
        </EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Engine</h3>} description={<p>How often new alerts are checked, and where they live (empty = the Wazuh app's index pattern).</p>}>
        <EuiFormRow label="Poll interval (seconds)" fullWidth><EuiFieldNumber value={form.poll_seconds} min={5} max={300} onChange={(e) => set({ poll_seconds: Number(e.target.value) })} disabled={!canWrite} /></EuiFormRow>
        <EuiFormRow label="Alerts index pattern" fullWidth><EuiFieldText fullWidth value={form.alerts_pattern} placeholder="from wazuh.yml" onChange={(e) => set({ alerts_pattern: e.target.value })} disabled={!canWrite} /></EuiFormRow>
        <EuiFormRow label="Audit" fullWidth><EuiSwitch label="Send run / approval / containment events to Wazuh (rules 100400-100419)" checked={form.forward_events} onChange={(e) => set({ forward_events: e.target.checked })} disabled={!canWrite} /></EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Case Management</h3>} description={<p>{form.case_mode === 'in_process' ? 'Connected directly to the Case Management plugin on this dashboard — no API key needed.' : 'The Case Management plugin is not on this node: use its external API with a key (Case Management › Settings › API keys, scope write).'}</p>}>
        <EuiFormRow label="Status" fullWidth><EuiHealth color={form.case_mode === 'none' ? 'danger' : 'success'}>{form.case_mode === 'in_process' ? 'in-process' : form.case_mode === 'api' ? 'REST API' : 'not configured'}</EuiHealth></EuiFormRow>
        <EuiFormRow label="Dashboard URL (API mode)" fullWidth><EuiFieldText fullWidth value={form.case_api_url} onChange={(e) => set({ case_api_url: e.target.value })} disabled={!canWrite} /></EuiFormRow>
        {secret('case_api_key', 'API key (API mode)')}
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Notifications</h3>} description={<p>Default destinations for Slack / Teams steps (a step can override the URL). Without one, those steps are skipped, not failed.</p>}>
        {secret('slack_webhook', 'Slack incoming webhook URL')}
        {secret('teams_webhook', 'Teams workflow / incoming webhook URL')}
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Threat intelligence</h3>} description={<p>Used by the Threat-intel lookup step. Free tiers are enough for a demo; lookups leave the network.</p>}>
        {secret('abuseipdb_key', 'AbuseIPDB API key')}
        {secret('virustotal_key', 'VirusTotal API key')}
      </EuiDescribedFormGroup>
      <EuiFlexGroup justifyContent="flexEnd"><EuiFlexItem grow={false}><EuiButton type="submit" fill isLoading={saving} isDisabled={!canWrite}>Save settings</EuiButton></EuiFlexItem></EuiFlexGroup>
      {form.updated_at && <EuiText size="xs" color="subdued" textAlign="right"><p>Last saved {ago(form.updated_at)} by {form.updated_by}</p></EuiText>}
    </EuiForm>
  );
};
