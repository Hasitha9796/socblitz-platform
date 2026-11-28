import React, { useState } from 'react';
import {
  EuiButton, EuiButtonEmpty, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiFlyout, EuiFlyoutBody, EuiFlyoutFooter, EuiFlyoutHeader, EuiForm, EuiFormRow, EuiRadioGroup,
  EuiSelect, EuiText, EuiTextArea, EuiTitle, EuiSpacer, EuiCallOut,
} from '@elastic/eui';
import { EXCEPTION_LABEL, ExceptionType } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, useAsync } from './common';

/**
 * Record an operator decision about one or more findings. Risk acceptances
 * and mitigations must expire (the maximum is a setting) — a permanent
 * "accepted" is how vulnerability programmes rot. False positives may be
 * permanent: they say the detection itself is wrong.
 */
export const ExceptionFlyout = ({ api, core, cves, agent, onClose, onSaved }: AppDeps & { cves: string[]; agent?: { id: string; name: string }; onClose: () => void; onSaved: () => void }) => {
  const { data: settings } = useAsync(() => api.settings(), []);
  const [type, setType] = useState<ExceptionType>('risk_accepted');
  const [scope, setScope] = useState<'host' | 'all'>(agent ? 'host' : 'all');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState('90');
  const [custom, setCustom] = useState('');
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const max = settings?.exception_max_days ?? 180;
  const options = [30, 60, 90, 180, 365].filter((d) => !max || d <= max).map((d) => ({ value: String(d), text: `${d} days` }));
  const expiresAt = (): string | undefined => {
    if (days === 'never') return undefined;
    if (days === 'custom') return custom ? new Date(custom).toISOString() : undefined;
    return new Date(Date.now() + Number(days) * 86400000).toISOString();
  };
  const save = async () => {
    setSaving(true); setErr(null);
    try {
      const r = await api.addException({ cves, type, reason: reason.trim(), agent_id: scope === 'host' ? agent?.id : undefined, expires_at: expiresAt() });
      core.notifications.toasts.addSuccess(`${EXCEPTION_LABEL[type]} recorded for ${r.length} CVE(s) — counts update after the next sync (started)`);
      onSaved(); onClose();
    } catch (e: any) { setErr(e.message); } finally { setSaving(false); }
  };
  return (
    <EuiFlyout onClose={onClose} size="s" ownFocus>
      <EuiFlyoutHeader hasBorder><EuiTitle size="m"><h2>Exception for {cves.length === 1 ? cves[0] : `${cves.length} CVEs`}</h2></EuiTitle></EuiFlyoutHeader>
      <EuiFlyoutBody>
        <ErrorCallout error={err} />
        <EuiForm component="form">
          <EuiFormRow label="Decision" fullWidth>
            <EuiRadioGroup idSelected={type} onChange={(id) => { setType(id as ExceptionType); if (id === 'false_positive' && max === 0) setDays('never'); }} options={(Object.keys(EXCEPTION_LABEL) as ExceptionType[]).map((t) => ({ id: t, label: EXCEPTION_LABEL[t] }))} />
          </EuiFormRow>
          <EuiText size="xs" color="subdued">
            {type === 'false_positive' ? 'The detection is wrong for this asset (e.g. the vulnerable component is not present or not reachable). It stops counting everywhere it applies.'
              : type === 'mitigated' ? 'A compensating control removes the exposure (WAF rule, feature disabled, network isolation). Re-check before it expires.'
                : 'The business owner accepts the risk for a limited time. It stops counting toward SLA, compliance and risk until it expires, then alerts.'}
          </EuiText>
          <EuiSpacer size="m" />
          {agent && (
            <EuiFormRow label="Applies to" fullWidth>
              <EuiRadioGroup idSelected={scope} onChange={(id) => setScope(id as 'host' | 'all')} options={[{ id: 'host', label: `Only ${agent.name}` }, { id: 'all', label: 'Every host' }]} />
            </EuiFormRow>
          )}
          <EuiFormRow label="Justification (kept for audit)" fullWidth>
            <EuiTextArea fullWidth rows={4} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Why, who approved it, ticket number…" />
          </EuiFormRow>
          <EuiFormRow label="Expires" fullWidth>
            <EuiSelect fullWidth value={days} onChange={(e) => setDays(e.target.value)} options={[...options, { value: 'custom', text: 'On a date…' }, ...(type === 'false_positive' || !max ? [{ value: 'never', text: 'Never' }] : [])]} />
          </EuiFormRow>
          {days === 'custom' && <EuiFormRow label="Expiry date" fullWidth><EuiFieldText type="date" value={custom} onChange={(e) => setCustom(e.target.value)} /></EuiFormRow>}
          {type !== 'false_positive' && days === 'never' && <EuiCallOut size="s" color="warning" title="Permanent risk acceptances are not allowed by the current settings" />}
        </EuiForm>
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="spaceBetween">
          <EuiFlexItem grow={false}><EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty></EuiFlexItem>
          <EuiFlexItem grow={false}><EuiButton fill onClick={save} isLoading={saving} isDisabled={reason.trim().length < 5 || (days === 'custom' && !custom)}>Record exception</EuiButton></EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};
