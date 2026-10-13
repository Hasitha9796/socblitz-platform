import React, { useMemo, useState } from 'react';
import {
  EuiFlyout,
  EuiFlyoutHeader,
  EuiFlyoutBody,
  EuiFlyoutFooter,
  EuiTitle,
  EuiComboBox,
  EuiFormRow,
  EuiFieldText,
  EuiFieldNumber,
  EuiSwitch,
  EuiButton,
  EuiButtonEmpty,
  EuiFlexGroup,
  EuiFlexItem,
  EuiText,
  EuiSpacer,
  EuiCallOut,
  EuiAccordion,
  EuiTextArea,
  EuiSelect,
} from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import type { ForensicsApi } from '../services/api';
import type { VrArtifact } from '../../common';
import { useAsync, ErrorCallout } from './common';

export interface CollectTarget {
  clientId: string;
  hostname: string;
  os?: string;
}

/**
 * Artifact picker + parameter form. Used for a single-endpoint collection
 * (target set) and, via `mode="hunt"`, for creating a fleet-wide hunt.
 */
export const CollectFlyout = ({
  api,
  core,
  target,
  mode = 'collect',
  onClose,
  onStarted,
}: {
  api: ForensicsApi;
  core: CoreStart;
  target?: CollectTarget;
  mode?: 'collect' | 'hunt';
  onClose: () => void;
  onStarted: (id: string) => void;
}) => {
  const artifacts = useAsync(() => api.artifacts(), []);
  const [selected, setSelected] = useState<Array<{ label: string; value: VrArtifact }>>([]);
  const [params, setParams] = useState<Record<string, string>>({});
  const [timeout, setTimeoutSec] = useState(600);
  const [urgent, setUrgent] = useState(false);
  // hunt-only
  const [description, setDescription] = useState('');
  const [includeLabels, setIncludeLabels] = useState<Array<{ label: string }>>([]);
  const [excludeLabels, setExcludeLabels] = useState<Array<{ label: string }>>([]);
  const [osFilter, setOsFilter] = useState<'' | 'windows' | 'linux' | 'darwin'>('');
  const [expiresHours, setExpiresHours] = useState(168);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const osPrefix = (target?.os || '').toLowerCase() === 'windows' ? 'Windows.' : (target?.os || '').toLowerCase() === 'linux' ? 'Linux.' : (target?.os || '').toLowerCase() === 'darwin' ? 'MacOS.' : '';
  const options = useMemo(() => {
    const list = (artifacts.data ?? []).filter((a) => a.type === 'client' || a.type === '' || a.type === 'CLIENT');
    // Put artifacts for the target's OS (and Generic.*) first.
    const rank = (a: VrArtifact) => (osPrefix && a.name.startsWith(osPrefix) ? 0 : a.name.startsWith('Generic.') ? 1 : 2);
    return list
      .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name))
      .map((a) => ({ label: a.name, value: a }));
  }, [artifacts.data, osPrefix]);

  const parameters = useMemo(() => {
    const seen = new Set<string>();
    const out: Array<{ artifact: string; name: string; description?: string; default?: string; type?: string }> = [];
    for (const s of selected) {
      for (const p of s.value.parameters) {
        if (seen.has(p.name)) continue;
        seen.add(p.name);
        out.push({ artifact: s.label, ...p });
      }
    }
    return out;
  }, [selected]);

  const submit = async () => {
    setSubmitting(true);
    setError(null);
    try {
      const names = selected.map((s) => s.label);
      // Only send parameters the user actually changed from the artifact default.
      const changed: Record<string, string> = {};
      for (const p of parameters) {
        const v = params[p.name];
        if (v !== undefined && v !== (p.default ?? '')) changed[p.name] = v;
      }
      if (mode === 'hunt') {
        const { hunt_id } = await api.createHunt({
          description: description || names.join(', '),
          artifacts: names,
          parameters: changed,
          includeLabels: includeLabels.map((l) => l.label),
          excludeLabels: excludeLabels.map((l) => l.label),
          os: osFilter || undefined,
          expiresHours,
        });
        core.notifications.toasts.addSuccess(`Hunt ${hunt_id} started`);
        onStarted(hunt_id);
      } else if (target) {
        const { flow_id } = await api.collect(target.clientId, { artifacts: names, parameters: changed, timeout, urgent });
        core.notifications.toasts.addSuccess(`Collection ${flow_id} scheduled on ${target.hostname}`);
        onStarted(flow_id);
      }
    } catch (e: any) {
      setError(e.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <EuiFlyout onClose={onClose} size="m" ownFocus>
      <EuiFlyoutHeader hasBorder>
        <EuiTitle size="m">
          <h2>{mode === 'hunt' ? 'New hunt' : `Collect from ${target?.hostname ?? ''}`}</h2>
        </EuiTitle>
        <EuiText size="s" color="subdued">
          {mode === 'hunt'
            ? 'Run the selected artifacts on every matching endpoint as they come online.'
            : 'The artifacts run on the endpoint the next time it checks in (usually within seconds when online).'}
        </EuiText>
      </EuiFlyoutHeader>
      <EuiFlyoutBody>
        <ErrorCallout error={artifacts.error ?? error} />
        {mode === 'hunt' ? (
          <EuiFormRow label="Description" fullWidth>
            <EuiFieldText fullWidth value={description} onChange={(e) => setDescription(e.target.value)} placeholder="e.g. Sweep for suspicious scheduled tasks" />
          </EuiFormRow>
        ) : null}
        <EuiFormRow label="Artifacts" fullWidth helpText={osPrefix ? `Artifacts for ${target?.os} and Generic.* are listed first.` : undefined}>
          <EuiComboBox
            fullWidth
            isLoading={artifacts.loading}
            placeholder="Type to search artifacts…"
            options={options}
            selectedOptions={selected}
            onChange={(sel) => setSelected(sel as any)}
            rowHeight={40}
            renderOption={(o: any) => (
              <div>
                <strong>{o.label}</strong>
                <br />
                <EuiText size="xs" color="subdued" style={{ whiteSpace: 'normal' }}>
                  {(o.value?.description || '').split('\n')[0].slice(0, 140)}
                </EuiText>
              </div>
            )}
          />
        </EuiFormRow>
        {parameters.length ? (
          <>
            <EuiSpacer size="m" />
            <EuiAccordion id="params" buttonContent={`Parameters (${parameters.length})`} initialIsOpen={parameters.length <= 8}>
              <EuiSpacer size="s" />
              {parameters.map((p) => (
                <EuiFormRow key={p.name} label={p.name} helpText={p.description ? `${p.artifact}: ${p.description.split('\n')[0]}` : p.artifact} fullWidth>
                  {(p.type || '').toLowerCase().includes('multiline') || (p.default ?? '').includes('\n') ? (
                    <EuiTextArea fullWidth compressed value={params[p.name] ?? p.default ?? ''} onChange={(e) => setParams({ ...params, [p.name]: e.target.value })} />
                  ) : (
                    <EuiFieldText fullWidth compressed value={params[p.name] ?? p.default ?? ''} onChange={(e) => setParams({ ...params, [p.name]: e.target.value })} />
                  )}
                </EuiFormRow>
              ))}
            </EuiAccordion>
          </>
        ) : null}
        <EuiSpacer size="m" />
        {mode === 'hunt' ? (
          <>
            <EuiFlexGroup>
              <EuiFlexItem>
                <EuiFormRow label="Only clients with labels">
                  <EuiComboBox noSuggestions selectedOptions={includeLabels} onCreateOption={(v) => setIncludeLabels([...includeLabels, { label: v }])} onChange={(s) => setIncludeLabels(s as any)} placeholder="any" />
                </EuiFormRow>
              </EuiFlexItem>
              <EuiFlexItem>
                <EuiFormRow label="Exclude clients with labels">
                  <EuiComboBox noSuggestions selectedOptions={excludeLabels} onCreateOption={(v) => setExcludeLabels([...excludeLabels, { label: v }])} onChange={(s) => setExcludeLabels(s as any)} placeholder="none" />
                </EuiFormRow>
              </EuiFlexItem>
            </EuiFlexGroup>
            <EuiFlexGroup>
              <EuiFlexItem>
                <EuiFormRow label="Operating system">
                  <EuiSelect
                    options={[
                      { value: '', text: 'All' },
                      { value: 'windows', text: 'Windows' },
                      { value: 'linux', text: 'Linux' },
                      { value: 'darwin', text: 'macOS' },
                    ]}
                    value={osFilter}
                    onChange={(e) => setOsFilter(e.target.value as any)}
                  />
                </EuiFormRow>
              </EuiFlexItem>
              <EuiFlexItem>
                <EuiFormRow label="Expires after (hours)">
                  <EuiFieldNumber value={expiresHours} min={1} onChange={(e) => setExpiresHours(Number(e.target.value) || 1)} />
                </EuiFormRow>
              </EuiFlexItem>
            </EuiFlexGroup>
          </>
        ) : (
          <EuiFlexGroup>
            <EuiFlexItem>
              <EuiFormRow label="Timeout (seconds)">
                <EuiFieldNumber value={timeout} min={10} onChange={(e) => setTimeoutSec(Number(e.target.value) || 600)} />
              </EuiFormRow>
            </EuiFlexItem>
            <EuiFlexItem>
              <EuiFormRow label="Priority" hasChildLabel={false}>
                <EuiSwitch label="Urgent (skip the queue)" checked={urgent} onChange={(e) => setUrgent(e.target.checked)} />
              </EuiFormRow>
            </EuiFlexItem>
          </EuiFlexGroup>
        )}
        {mode === 'collect' && selected.some((s) => s.label.includes('Remediation')) ? (
          <>
            <EuiSpacer size="s" />
            <EuiCallOut size="s" color="warning" iconType="alert" title="This artifact changes the endpoint (remediation), it doesn't just read from it." />
          </>
        ) : null}
      </EuiFlyoutBody>
      <EuiFlyoutFooter>
        <EuiFlexGroup justifyContent="spaceBetween">
          <EuiFlexItem grow={false}>
            <EuiButtonEmpty onClick={onClose}>Cancel</EuiButtonEmpty>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButton fill iconType="play" isDisabled={!selected.length} isLoading={submitting} onClick={submit}>
              {mode === 'hunt' ? 'Start hunt' : 'Start collection'}
            </EuiButton>
          </EuiFlexItem>
        </EuiFlexGroup>
      </EuiFlyoutFooter>
    </EuiFlyout>
  );
};
