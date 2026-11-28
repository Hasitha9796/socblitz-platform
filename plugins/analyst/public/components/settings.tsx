import React, { useEffect, useState } from 'react';
import {
  EuiButton, EuiButtonEmpty, EuiCallOut, EuiDescribedFormGroup, EuiFieldNumber, EuiFieldPassword, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiForm, EuiFormRow,
  EuiPanel, EuiSelect, EuiSpacer, EuiSwitch, EuiText, EuiTextArea, EuiTitle, EuiButtonGroup, EuiRange,
} from '@elastic/eui';
import { AnalystSettings, MODELS, SECRET_MASK, SEVERITIES } from '../../common';
import type { AppDeps } from './app';
import { ago, ErrorCallout, Loading, useAsync } from './common';

type ListKey = 'ignore_rule_ids' | 'ignore_groups' | 'email_cc' | 'fallback_emails';
const LIST_KEYS: ListKey[] = ['ignore_rule_ids', 'ignore_groups', 'email_cc', 'fallback_emails'];

export const SettingsPage = ({ api, core, canWrite }: AppDeps) => {
  const { data, error, setData } = useAsync(() => api.settings(), []);
  const [form, setForm] = useState<AnalystSettings>();
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string>();
  const [testTo, setTestTo] = useState('');
  const [testing, setTesting] = useState<'model' | 'email'>();
  useEffect(() => { if (data) setForm(data); }, [data]);
  if (!form) return error ? <ErrorCallout error={error} /> : <Loading />;
  const set = (patch: Partial<AnalystSettings>) => setForm({ ...form, ...patch });
  const dis = !canWrite;
  const lines = (k: ListKey, rows = 3, placeholder = '') => (
    <EuiTextArea fullWidth rows={rows} value={(form[k] ?? []).join('\n')} placeholder={placeholder} onChange={(e) => set({ [k]: e.target.value.split('\n') } as any)} disabled={dis} />
  );
  const num = (k: keyof AnalystSettings, min: number, max: number, step = 1) => (
    <EuiFieldNumber fullWidth value={form[k] as number} min={min} max={max} step={step} onChange={(e) => set({ [k]: Number(e.target.value) } as any)} disabled={dis} />
  );
  const pct = (k: 'close_confidence' | 'escalate_confidence', min: number) => (
    <EuiRange fullWidth min={min} max={100} step={5} value={Math.round(form[k] * 100)} showInput append="%" onChange={(e: any) => set({ [k]: Number(e.currentTarget.value) / 100 } as any)} disabled={dis} />
  );
  const save = async (override?: Partial<AnalystSettings>) => {
    setSaving(true);
    setErr(undefined);
    try {
      const body: any = { ...form, ...(override ?? {}) };
      for (const k of LIST_KEYS) body[k] = (body[k] ?? []).map((x: string) => x.trim()).filter(Boolean);
      const s = await api.saveSettings(body);
      setData(s);
      core.notifications.toasts.addSuccess('Settings saved');
    } catch (e: any) { setErr(e.message); } finally { setSaving(false); }
  };
  const testModel = async () => {
    setTesting('model');
    try {
      const r = await api.testModel(form.anthropic_api_key, form.model);
      r.ok ? core.notifications.toasts.addSuccess(`Claude answered (${r.model})`) : core.notifications.toasts.addDanger(r.error ?? 'failed');
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setTesting(undefined); }
  };
  const testEmail = async () => {
    setTesting('email');
    try {
      const r = await api.testEmail(testTo);
      r.ok ? core.notifications.toasts.addSuccess(`Test email sent to ${testTo}`) : core.notifications.toasts.addDanger(r.error ?? 'failed');
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setTesting(undefined); }
  };
  return (
    <EuiForm component="form" onSubmit={(e: React.FormEvent) => { e.preventDefault(); save(); }}>
      <ErrorCallout error={err} />
      <EuiPanel hasBorder paddingSize="m" color={form.enabled ? (form.mode === 'shadow' ? 'warning' : 'success') : undefined}>
        <EuiFlexGroup alignItems="center" wrap>
          <EuiFlexItem style={{ minWidth: 280 }}>
            <EuiTitle size="xs"><h3>{form.enabled ? `The analyst is ON (${form.mode})` : 'The analyst is OFF'}</h3></EuiTitle>
            <EuiText size="s" color="subdued"><p>
              <b>Active</b>: closes false positives, opens cases and emails clients. <b>Shadow</b>: investigates and records what it would do; a person decides everything.
              Switching on starts from new alerts — the backlog is not triaged.
            </p></EuiText>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonGroup legend="Mode" isDisabled={dis} idSelected={form.mode} onChange={(id) => set({ mode: id as any })} options={[{ id: 'shadow', label: 'Shadow' }, { id: 'active', label: 'Active' }]} />
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButton fill color={form.enabled ? 'danger' : 'success'} iconType={form.enabled ? 'pause' : 'play'} isDisabled={dis} isLoading={saving} onClick={() => save({ enabled: !form.enabled })}>
              {form.enabled ? 'Switch off' : 'Switch on'}
            </EuiButton>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiPanel>
      <EuiSpacer />
      <EuiDescribedFormGroup title={<h3>Model</h3>} description={<p>Claude investigates every incident. Alert data (hostnames, IPs, usernames, log lines) is sent to Anthropic — make sure your client agreements allow it. Higher effort = more thorough and more expensive.</p>}>
        <EuiFormRow label="Anthropic API key" fullWidth>
          <EuiFieldPassword fullWidth type="dual" value={form.anthropic_api_key} placeholder={form.anthropic_api_key === SECRET_MASK ? 'set' : 'sk-ant-…'} onChange={(e) => set({ anthropic_api_key: e.target.value })} disabled={dis} />
        </EuiFormRow>
        <EuiFormRow label="Model" fullWidth><EuiSelect fullWidth value={form.model} options={MODELS} onChange={(e) => set({ model: e.target.value })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="Effort" fullWidth>
          <EuiSelect fullWidth value={form.effort} onChange={(e) => set({ effort: e.target.value as any })} disabled={dis}
            options={['low', 'medium', 'high', 'xhigh'].map((x) => ({ value: x, text: x === 'medium' ? 'medium (recommended)' : x }))} />
        </EuiFormRow>
        <EuiFormRow label="Tool calls per investigation (max)" fullWidth>{num('max_tool_calls', 2, 40)}</EuiFormRow>
        <EuiButtonEmpty size="s" iconType="check" isLoading={testing === 'model'} isDisabled={dis} onClick={testModel}>Test connection</EuiButtonEmpty>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>What it triages</h3>} description={<p>Alerts below the minimum level are never looked at. Related alerts (same rule, agent and source IP / user) inside the window form one incident and are investigated once.</p>}>
        <EuiFormRow label="Minimum rule level" fullWidth>{num('min_level', 0, 16)}</EuiFormRow>
        <EuiFormRow label="Group window (minutes)" fullWidth>{num('group_window_min', 1, 1440)}</EuiFormRow>
        <EuiFormRow label="Ignore rule ids" helpText="One per line." fullWidth>{lines('ignore_rule_ids')}</EuiFormRow>
        <EuiFormRow label="Ignore rule groups" helpText="One per line." fullWidth>{lines('ignore_groups')}</EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Decisions</h3>} description={<p>True positives and suspicious incidents always get a case. Below these thresholds a person decides instead (Needs review).</p>}>
        <EuiFormRow label="Auto-close false positives / benign at confidence ≥" fullWidth>{pct('close_confidence', 50)}</EuiFormRow>
        <EuiFormRow label="Email the client at confidence ≥" fullWidth>{pct('escalate_confidence', 0)}</EuiFormRow>
        <EuiFormRow label="Never auto-close at rule level ≥" helpText="Protects the most severe detections: a false-positive verdict on these goes to review." fullWidth>{num('never_close_level', 1, 17)}</EuiFormRow>
        <EuiFormRow label="Repeat decisions for (hours)" helpText="A repeat of a confidently closed (or analyst-confirmed) incident on the same rule, agent and entity is closed without a new investigation; a repeat of an escalation with its case still open is added to that case. 0 = always investigate." fullWidth>{num('precedent_hours', 0, 720)}</EuiFormRow>
        <EuiFormRow label="Case assignee" helpText="Dashboard user who owns AI-opened cases. Empty = unassigned." fullWidth><EuiFieldText fullWidth value={form.case_assignee} onChange={(e) => set({ case_assignee: e.target.value })} disabled={dis} /></EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Investigation &amp; response</h3>} description={<p>
        After an escalation, a second agent investigates in depth — timeline, other affected hosts, process lineage, exposure — posts the report to the case and
        proposes containment. Proposals are checked (same client only, targets must appear in the evidence, no internal IPs or built-in accounts) and run through
        <b> Workflows</b>, so its kill switch, protected lists and live-action budget apply. Start with <b>simulate</b>: approved actions are recorded as "would have…".
      </p>}>
        <EuiFormRow fullWidth><EuiSwitch label="Investigate escalations in depth" checked={form.investigate_enabled} onChange={(e) => set({ investigate_enabled: e.target.checked })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="Investigate escalations at severity ≥" fullWidth>
          <EuiSelect fullWidth value={form.investigate_min_severity} options={SEVERITIES.map((x) => ({ value: x, text: x }))} onChange={(e) => set({ investigate_min_severity: e.target.value as any })} disabled={dis} />
        </EuiFormRow>
        <EuiFormRow label="Investigation model" helpText="A stronger model pays off here; triage can stay on a cheaper one." fullWidth>
          <EuiSelect fullWidth value={form.investigate_model} options={[{ value: '', text: 'same as triage' }, ...MODELS]} onChange={(e) => set({ investigate_model: e.target.value })} disabled={dis} />
        </EuiFormRow>
        <EuiFormRow label="Tool calls per investigation (max)" fullWidth>{num('investigate_max_tool_calls', 4, 60)}</EuiFormRow>
        <EuiFormRow label="Containment" fullWidth>
          <EuiSelect fullWidth value={form.response_mode} onChange={(e) => set({ response_mode: e.target.value as any })} disabled={dis} options={[
            { value: 'off', text: 'Off — investigate only, propose nothing' },
            { value: 'propose', text: 'Propose — every action needs an analyst (recommended)' },
            { value: 'auto_low_risk', text: 'Auto low-risk — evidence collection and ≤24 h blocks of the attacking IP run on their own' },
          ]} />
        </EuiFormRow>
        <EuiFormRow label="Approved actions run" fullWidth>
          <EuiButtonGroup legend="Containment mode" isDisabled={dis} idSelected={form.response_containment} onChange={(id) => set({ response_containment: id as any })}
            options={[{ id: 'simulate', label: 'Simulated' }, { id: 'live', label: 'Live' }]} />
        </EuiFormRow>
        {form.response_containment === 'live' && <EuiCallOut size="s" color="danger" iconType="alert" title="Live: approved actions change endpoints and firewalls." />}
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Budget</h3>} description={<p>Over budget, incidents wait in the queue (and go to review after 24 h). Repeats handled by precedent cost nothing.</p>}>
        <EuiFormRow label="Investigations per hour (max)" fullWidth>{num('max_triage_per_hour', 1, 1000)}</EuiFormRow>
        <EuiFormRow label="Daily spend cap (USD, 0 = none)" fullWidth>{num('daily_budget_usd', 0, 100000, 1)}</EuiFormRow>
        <EuiFormRow label="Parallel investigations" fullWidth>{num('concurrency', 1, 8)}</EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Client email</h3>} description={<p>Sent through the SMTP relay configured in Case Management › Settings › Email. Recipients come from Clients.</p>}>
        <EuiFormRow fullWidth><EuiSwitch label="Email clients about escalated incidents" checked={form.email_enabled} onChange={(e) => set({ email_enabled: e.target.checked })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="Copy every client email to" helpText="The SOC mailbox, one per line." fullWidth>{lines('email_cc', 2, 'soc@socblitz.com.au')}</EuiFormRow>
        <EuiFormRow label="Unmapped agents: email" helpText="Escalations on agents that belong to no client. Empty = no email." fullWidth>{lines('fallback_emails', 2)}</EuiFormRow>
        <EuiFormRow label="Signature" fullWidth><EuiTextArea fullWidth rows={2} value={form.email_signature} onChange={(e) => set({ email_signature: e.target.value })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="Send a test email" fullWidth>
          <EuiFlexGroup gutterSize="s">
            <EuiFlexItem><EuiFieldText fullWidth value={testTo} placeholder="you@example.com" onChange={(e) => setTestTo(e.target.value)} /></EuiFlexItem>
            <EuiFlexItem grow={false}><EuiButton isLoading={testing === 'email'} isDisabled={dis || !testTo} onClick={testEmail}>Send</EuiButton></EuiFlexItem>
          </EuiFlexGroup>
        </EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>SOC context</h3>} description={<p>Given to the analyst on every investigation: your environment, known scanners, policies, anything an L1 learns in their first week. Per-client context goes in Clients.</p>}>
        <EuiFormRow fullWidth><EuiTextArea fullWidth rows={6} value={form.soc_context} onChange={(e) => set({ soc_context: e.target.value })} disabled={dis}
          placeholder={'The manager is internet-facing; SSH brute force against it is constant background noise.\nsplunk is a log collector, not a client asset.'} /></EuiFormRow>
      </EuiDescribedFormGroup>
      <EuiDescribedFormGroup title={<h3>Integrations</h3>} description={<p>Threat-intel keys fall back to the Workflows plugin's when empty. Audit events are rules 100500-100519.</p>}>
        <EuiFormRow label="AbuseIPDB API key" fullWidth><EuiFieldPassword fullWidth type="dual" value={form.abuseipdb_key} onChange={(e) => set({ abuseipdb_key: e.target.value })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="VirusTotal API key" fullWidth><EuiFieldPassword fullWidth type="dual" value={form.virustotal_key} onChange={(e) => set({ virustotal_key: e.target.value })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="Alerts index pattern" fullWidth><EuiFieldText fullWidth value={form.alerts_pattern} placeholder="from wazuh.yml" onChange={(e) => set({ alerts_pattern: e.target.value })} disabled={dis} /></EuiFormRow>
        <EuiFormRow label="Poll interval (seconds)" fullWidth>{num('poll_seconds', 10, 600)}</EuiFormRow>
        <EuiFormRow fullWidth><EuiSwitch label="Send every decision to Wazuh as an audit event" checked={form.forward_events} onChange={(e) => set({ forward_events: e.target.checked })} disabled={dis} /></EuiFormRow>
      </EuiDescribedFormGroup>
      {form.mode === 'active' && form.enabled && <><EuiCallOut size="s" color="warning" iconType="alert" title="Active mode: saved changes apply to the next decision." /><EuiSpacer size="s" /></>}
      <EuiFlexGroup justifyContent="flexEnd"><EuiFlexItem grow={false}><EuiButton type="submit" fill isLoading={saving} isDisabled={dis}>Save settings</EuiButton></EuiFlexItem></EuiFlexGroup>
      {form.updated_at && <EuiText size="xs" color="subdued" textAlign="right"><p>Last saved {ago(form.updated_at)} by {form.updated_by}</p></EuiText>}
    </EuiForm>
  );
};
