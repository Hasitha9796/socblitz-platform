import React, { useEffect, useState } from 'react';
import { EuiButton, EuiButtonIcon, EuiFieldNumber, EuiFieldText, EuiFlexGroup, EuiFlexItem, EuiForm, EuiFormRow, EuiPanel, EuiSpacer, EuiSwitch, EuiText, EuiTitle, EuiComboBox, EuiCallOut } from '@elastic/eui';
import { PatchSettings, SEVERITIES } from '../../common';
import type { AppDeps } from './app';
import { ErrorCallout, Loading, RebootSelect, useAsync, fmtTs } from './common';

const Section = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <EuiPanel hasShadow={false} hasBorder paddingSize="m"><EuiTitle size="xs"><h3>{title}</h3></EuiTitle><EuiSpacer size="s" />{children}</EuiPanel>
);

export const SettingsPage = ({ api, core }: AppDeps) => {
  const { data, error } = useAsync(() => api.settings(), []);
  const { data: status } = useAsync(() => api.status(), []);
  const { data: fleet } = useAsync(() => api.agents(), []);
  const [v, setV] = useState<PatchSettings | undefined>();
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (data) setV(data); }, [data]);
  if (error) return <ErrorCallout error={error} />;
  if (!v) return <Loading />;
  const set = (p: Partial<PatchSettings>) => setV({ ...v, ...p });
  const num = (k: keyof PatchSettings) => ({ value: v[k] as number, onChange: (e: React.ChangeEvent<HTMLInputElement>) => set({ [k]: Number(e.target.value) } as any) });
  const save = async () => {
    setSaving(true);
    try { setV(await api.saveSettings(v)); core.notifications.toasts.addSuccess('Settings saved — they apply from the next sync / scan'); } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setSaving(false); }
  };
  const ro = !status?.can_write;
  return (
    <EuiForm component="form">
      {ro && <><EuiCallOut size="s" color="primary" title="Read-only: changing settings needs a writer role" /><EuiSpacer size="s" /></>}
      <EuiFlexGroup gutterSize="m">
        <EuiFlexItem>
          <Section title="Endpoint scans">
            <EuiFormRow><EuiSwitch label="Scan every host for available updates on a schedule" checked={v.scan_enabled} onChange={(e) => set({ scan_enabled: e.target.checked })} disabled={ro} /></EuiFormRow>
            <EuiFormRow label="Scan interval (hours)"><EuiFieldNumber min={1} {...num('scan_interval_hours')} disabled={ro} /></EuiFormRow>
            <EuiFormRow helpText="apt-get update / dnf makecache / an online Windows Update search before listing. Slower but current."><EuiSwitch label="Refresh the package index before scanning" checked={v.scan_refresh_index} onChange={(e) => set({ scan_refresh_index: e.target.checked })} disabled={ro} /></EuiFormRow>
            <EuiFormRow label="Scan timeout (seconds)" helpText="A first Windows Update search can take several minutes."><EuiFieldNumber min={60} {...num('scan_timeout_seconds')} disabled={ro} /></EuiFormRow>
            <EuiFormRow label="Install timeout (seconds)"><EuiFieldNumber min={60} {...num('apply_timeout_seconds')} disabled={ro} /></EuiFormRow>
          </Section>
          <EuiSpacer size="m" />
          <Section title="Accuracy & prioritisation">
            <EuiFormRow helpText="The detector reports every installed kernel package. Only the running one is exploitable; old kernels kept for rollback and a newer one waiting for a reboot are shown apart and not counted. A newer installed kernel that lacks a CVE marks it 'fixed by reboot'.">
              <EuiSwitch label="Count only the running kernel" checked={v.ignore_inactive_kernels} onChange={(e) => set({ ignore_inactive_kernels: e.target.checked })} disabled={ro} />
            </EuiFormRow>
            <EuiFormRow helpText="Downloads the CISA Known Exploited Vulnerabilities catalog and FIRST EPSS scores once a day (cisa.gov, empiricalsecurity.com) and ranks CVEs by real-world exploitation, not CVSS alone.">
              <EuiSwitch label="Threat intelligence (CISA KEV + EPSS)" checked={v.intel_enabled} onChange={(e) => set({ intel_enabled: e.target.checked })} disabled={ro} />
            </EuiFormRow>
            <EuiFlexGroup gutterSize="s">
              <EuiFlexItem><EuiFormRow label="KEV patch SLA (days)" helpText="KEV CVEs are due after min(severity SLA, this). CISA gives federal agencies 14–21 days."><EuiFieldNumber min={0} {...num('kev_sla_days')} disabled={ro} /></EuiFormRow></EuiFlexItem>
              <EuiFlexItem><EuiFormRow label="Longest risk acceptance (days)" helpText="0 = unlimited. False positives may be permanent."><EuiFieldNumber min={0} {...num('exception_max_days')} disabled={ro} /></EuiFormRow></EuiFlexItem>
            </EuiFlexGroup>
            <EuiFormRow label="Asset criticality by agent group (1 minimal … 5 crown jewel; default 3)" fullWidth helpText="A host takes the highest value of its groups unless set on the host page. Criticality moves CVE risk by ±10 and scales host risk.">
              <div>
                {Object.entries(v.group_criticality ?? {}).map(([g, c]) => (
                  <EuiFlexGroup key={g} gutterSize="s" alignItems="center" responsive={false}>
                    <EuiFlexItem><EuiText size="s">{g}</EuiText></EuiFlexItem>
                    <EuiFlexItem grow={false}><EuiFieldNumber compressed min={1} max={5} style={{ width: 70 }} value={c} disabled={ro} onChange={(e) => set({ group_criticality: { ...v.group_criticality, [g]: Math.max(1, Math.min(5, Number(e.target.value) || 3)) } })} /></EuiFlexItem>
                    <EuiFlexItem grow={false}><EuiButtonIcon iconType="cross" aria-label="remove" disabled={ro} onClick={() => { const n = { ...v.group_criticality }; delete n[g]; set({ group_criticality: n }); }} /></EuiFlexItem>
                  </EuiFlexGroup>
                ))}
                <EuiSpacer size="xs" />
                <EuiComboBox compressed placeholder="Add a group…" singleSelection={{ asPlainText: true }} options={(fleet?.groups ?? []).filter((g) => !(g.name in (v.group_criticality ?? {}))).map((g) => ({ label: g.name }))} selectedOptions={[]}
                  onChange={(sel) => { if (sel[0]) set({ group_criticality: { ...v.group_criticality, [sel[0].label]: 4 } }); }} isDisabled={ro} />
              </div>
            </EuiFormRow>
          </Section>
          <EuiSpacer size="m" />
          <Section title="Vulnerability sync">
            <EuiFormRow label="Detector index pattern" helpText="Where the manager's vulnerability detector writes (indexer)."><EuiFieldText value={v.vuln_pattern} onChange={(e) => set({ vuln_pattern: e.target.value })} disabled={ro} /></EuiFormRow>
            <EuiFormRow label="Sync interval (minutes)"><EuiFieldNumber min={5} {...num('sync_interval_minutes')} disabled={ro} /></EuiFormRow>
          </Section>
        </EuiFlexItem>
        <EuiFlexItem>
          <Section title="Patch SLA (days from detection)">
            <EuiFlexGroup gutterSize="s" wrap>
              {SEVERITIES.map((s) => (
                <EuiFlexItem key={s} grow={false}><EuiFormRow label={s}><EuiFieldNumber min={0} style={{ width: 90 }} value={v.sla_days[s]} onChange={(e) => set({ sla_days: { ...v.sla_days, [s]: Number(e.target.value) } })} disabled={ro} /></EuiFormRow></EuiFlexItem>
              ))}
            </EuiFlexGroup>
            <EuiText size="xs" color="subdued">A CVE older than its SLA counts as overdue on the host and the fleet, deducts from the compliance score and raises a daily alert. Excepted findings never count.</EuiText>
          </Section>
          <EuiSpacer size="m" />
          <Section title="Compliance">
            <EuiFlexGroup gutterSize="s">
              <EuiFlexItem><EuiFormRow label="Compliant at score ≥"><EuiFieldNumber min={1} max={100} value={v.compliance.compliant} onChange={(e) => set({ compliance: { ...v.compliance, compliant: Number(e.target.value) } })} disabled={ro} /></EuiFormRow></EuiFlexItem>
              <EuiFlexItem><EuiFormRow label="At risk at score ≥"><EuiFieldNumber min={0} max={99} value={v.compliance.at_risk} onChange={(e) => set({ compliance: { ...v.compliance, at_risk: Number(e.target.value) } })} disabled={ro} /></EuiFormRow></EuiFlexItem>
              <EuiFlexItem><EuiFormRow label="Reboot grace (days)" helpText="alert after this"><EuiFieldNumber min={0} {...num('reboot_grace_days')} disabled={ro} /></EuiFormRow></EuiFlexItem>
            </EuiFlexGroup>
            <EuiText size="xs" color="subdued">Deductions: 4 per pending security update (max 40), 1 per other update (max 10), 10 per critical / 5 per high / 2 per medium CVE past SLA (max 30/20/10), 5 per open CISA KEV CVE (max 20), 10 for a pending reboot (15 past grace), 20 never scanned, 10 stale scan.</EuiText>
          </Section>
          <EuiSpacer size="m" />
          <Section title="Patching defaults">
            <EuiFormRow label="Default reboot policy"><RebootSelect value={v.default_reboot} onChange={(r) => set({ default_reboot: r })} /></EuiFormRow>
            <EuiFormRow label="Never install (patterns)" helpText="Regular expressions matched against the package name or update title, e.g. ^linux-image, ^docker, Preview" fullWidth>
              <EuiComboBox fullWidth noSuggestions selectedOptions={v.excluded_packages.map((p) => ({ label: p }))} onChange={(s) => set({ excluded_packages: s.map((o) => o.label) })} onCreateOption={(p) => set({ excluded_packages: [...v.excluded_packages, p.trim()] })} isDisabled={ro} />
            </EuiFormRow>
            <EuiFormRow><EuiSwitch label="Forward events to the Wazuh manager (rules 100800–100819)" checked={v.alert_to_wazuh} onChange={(e) => set({ alert_to_wazuh: e.target.checked })} disabled={ro} /></EuiFormRow>
          </Section>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup alignItems="center"><EuiFlexItem grow={false}><EuiButton fill onClick={save} isLoading={saving} isDisabled={ro}>Save settings</EuiButton></EuiFlexItem>
        {v.updated_at && <EuiFlexItem><EuiText size="xs" color="subdued">last changed {fmtTs(v.updated_at)} by {v.updated_by}</EuiText></EuiFlexItem>}</EuiFlexGroup>
    </EuiForm>
  );
};
