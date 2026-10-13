import React, { useEffect, useState } from 'react';
import {
  EuiButton, EuiCallOut, EuiCheckboxGroup, EuiFieldNumber, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiForm, EuiFormRow, EuiPanel, EuiSpacer, EuiSwitch, EuiText, EuiTextArea, EuiTitle,
} from '@elastic/eui';
import { BANDS, UebaSettings } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, useAsync } from './common';

/** The three panels only share a row while each still has room for its form rows. */
const THIRD: React.CSSProperties = { minWidth: 'min(100%, 340px)' };

export const SettingsPage = ({ api, core }: AppDeps) => {
  const { data, error, reload } = useAsync(() => api.settings(), []);
  const st = useAsync(() => api.status(), []);
  const [s, setS] = useState<UebaSettings | undefined>();
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (data) setS(data); }, [data]);
  if (error) return <ErrorCallout error={error} />;
  if (!s) return <Loading />;
  const canWrite = st.data?.can_write;
  const num = (k: keyof UebaSettings) => ({ value: s[k] as number, onChange: (e: any) => setS({ ...s, [k]: Number(e.target.value) }), disabled: !canWrite });
  const band = (k: keyof UebaSettings['bands']) => ({ value: s.bands[k], onChange: (e: any) => setS({ ...s, bands: { ...s.bands, [k]: Number(e.target.value) } }), disabled: !canWrite });
  const save = async () => {
    setSaving(true);
    try { await api.saveSettings(s); core.notifications.toasts.addSuccess('Settings saved — they apply on the next refresh'); reload(); }
    catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setSaving(false); }
  };
  return (
    <EuiForm component="form" onSubmit={(e) => { e.preventDefault(); save(); }}>
      {!canWrite && st.data && <><EuiCallOut size="s" iconType="lock" title="Read-only: your role cannot change UEBA settings." /><EuiSpacer size="m" /></>}
      <EuiFlexGroup gutterSize="m" wrap>
        <EuiFlexItem style={THIRD}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Scoring</h3></EuiTitle>
            <EuiText size="xs" color="subdued"><p>score = 100 · (1 − e<sup>−(mass + bonus) / k</sup>), mass = Σ<sub>level</sub> level²/10 · log<sub>2</sub>(1 + n) · 0.5<sup>age / half-life</sup></p></EuiText>
            <EuiSpacer size="s" />
            <EuiFormRow label="Scoring window (days)" helpText="Alerts older than this do not count."><EuiFieldNumber compressed min={1} max={30} {...num('window_days')} /></EuiFormRow>
            <EuiFormRow label="Half-life (days)" helpText="How fast an alert's weight fades."><EuiFieldNumber compressed min={0.5} max={30} step={0.5} {...num('half_life_days')} /></EuiFormRow>
            <EuiFormRow label="k (normalisation)" helpText="Lower = scores climb faster. With k=60 one level-12 alert scores ~21, twenty of them ~65, and 1 000 level-3 alerts ~14."><EuiFieldNumber compressed min={5} max={1000} {...num('k')} /></EuiFormRow>
            <EuiFormRow label="Minimum alert level"><EuiFieldNumber compressed min={1} max={15} {...num('min_level')} /></EuiFormRow>
            <EuiFormRow label="Band thresholds (critical / high / medium / low)">
              <EuiFlexGroup gutterSize="xs" responsive={false}>
                {(['critical', 'high', 'medium', 'low'] as const).map((b) => <EuiFlexItem key={b}><EuiFieldNumber compressed min={0} max={100} {...band(b)} /></EuiFlexItem>)}
              </EuiFlexGroup>
            </EuiFormRow>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={THIRD}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Behaviour baseline & engine</h3></EuiTitle>
            <EuiSpacer size="s" />
            <EuiFormRow label="Baseline (days)" helpText="History each entity is compared with for anomalies."><EuiFieldNumber compressed min={7} max={90} {...num('baseline_days')} /></EuiFormRow>
            <EuiFormRow label="Refresh every (minutes)"><EuiFieldNumber compressed min={5} max={1440} {...num('refresh_minutes')} /></EuiFormRow>
            <EuiFormRow label="Privileged accounts (regex)" helpText="Case-insensitive; used by the GeoIP pack and the anomaly severities."><EuiFieldText compressed value={s.privileged_users_regex} onChange={(e) => setS({ ...s, privileged_users_regex: e.target.value })} disabled={!canWrite} /></EuiFormRow>
            <EuiFormRow label="Ignore these users" helpText="One per line. Machine accounts (name$), DWM/UMFD sessions and SIDs are always ignored.">
              <EuiTextArea compressed rows={4} value={s.ignore_users.join('\n')} onChange={(e) => setS({ ...s, ignore_users: e.target.value.split('\n').map((x) => x.trim()).filter(Boolean) })} disabled={!canWrite} />
            </EuiFormRow>
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem style={THIRD}>
          <EuiPanel hasShadow={false} hasBorder paddingSize="m">
            <EuiTitle size="xs"><h3>Wazuh alerts</h3></EuiTitle>
            <EuiText size="xs" color="subdued"><p>Risk-band escalations and anomalies are sent to the manager as <code>{'{"socblitz_ueba": …}'}</code> events; rules 100700–100719 (tuning/socblitz-ueba-tuning.xml) turn them into alerts.</p></EuiText>
            <EuiSpacer size="s" />
            <EuiFormRow><EuiSwitch label="Forward to the Wazuh manager" checked={s.alert_to_wazuh} onChange={(e) => setS({ ...s, alert_to_wazuh: e.target.checked })} disabled={!canWrite} /></EuiFormRow>
            <EuiFormRow label="Forward when an entity enters">
              <EuiCheckboxGroup options={BANDS.filter((b) => b !== 'info').map((b) => ({ id: b, label: b }))} idToSelectedMap={Object.fromEntries(s.alert_bands.map((b) => [b, true]))}
                onChange={(id) => setS({ ...s, alert_bands: s.alert_bands.includes(id as any) ? s.alert_bands.filter((b) => b !== id) : [...s.alert_bands, id as any] })} disabled={!canWrite} />
            </EuiFormRow>
            <EuiFormRow label="Forward anomalies of severity">
              <EuiCheckboxGroup options={[{ id: 'high', label: 'high' }, { id: 'medium', label: 'medium' }, { id: 'low', label: 'low' }]} idToSelectedMap={Object.fromEntries(s.alert_anomaly_severity.map((b) => [b, true]))}
                onChange={(id) => setS({ ...s, alert_anomaly_severity: s.alert_anomaly_severity.includes(id as any) ? s.alert_anomaly_severity.filter((b) => b !== id) : [...s.alert_anomaly_severity, id as any] })} disabled={!canWrite} />
            </EuiFormRow>
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {canWrite && <EuiButton type="submit" fill isLoading={saving}>Save settings</EuiButton>}
      {s.updated_at && <EuiText size="xs" color="subdued">Last saved {new Date(s.updated_at).toLocaleString()} by {s.updated_by}</EuiText>}
    </EuiForm>
  );
};
