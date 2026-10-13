import React, { useState } from 'react';
import { useHistory } from 'react-router-dom';
import {
  EuiBasicTable, EuiButton, EuiFlexGroup, EuiFlexItem, EuiSwitch, EuiText, EuiLink, EuiSpacer, EuiEmptyPrompt, EuiPanel, EuiIcon, EuiTitle, EuiBadge, EuiFlyout,
  EuiFlyoutHeader, EuiFlyoutBody, EuiButtonEmpty, EuiFlexGrid, EuiToolTip,
} from '@elastic/eui';
import type { CoreStart } from '../../../../src/core/public';
import { Template, Workflow } from '../../common';
import type { WorkflowApi } from '../services/api';
import { ago, ErrorCallout, Loading, ModeBadge, useAsync } from './common';
import { Flow, triggerSummary } from './flow';

export const WorkflowsPage = ({ api, core, canWrite }: { api: WorkflowApi; core: CoreStart; canWrite: boolean }) => {
  const history = useHistory();
  const { data, error, loading, reload } = useAsync(() => api.workflows(), []);
  const [busy, setBusy] = useState<string>();
  const toggle = async (w: Workflow) => {
    setBusy(w.id);
    try {
      const { id, created_at, created_by, updated_at, updated_by, version, last_run_at, runs_total, ...input } = w;
      await api.update(w.id, { ...input, enabled: !w.enabled });
      core.notifications.toasts.addSuccess(`"${w.name}" ${w.enabled ? 'disabled' : 'enabled'}`);
      await reload();
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(undefined); }
  };
  if (loading && !data) return <Loading />;
  return (
    <>
      <ErrorCallout error={error} />
      <EuiFlexGroup justifyContent="flexEnd" gutterSize="s">
        <EuiFlexItem grow={false}><EuiButton iconType="documents" onClick={() => history.push('/templates')}>From a template</EuiButton></EuiFlexItem>
        <EuiFlexItem grow={false}><EuiButton fill iconType="plusInCircle" isDisabled={!canWrite} onClick={() => history.push('/workflows/new')}>New workflow</EuiButton></EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      {data && !data.length ? (
        <EuiEmptyPrompt iconType="graphApp" title={<h2>No workflows yet</h2>}
          body={<p>Start from one of the MDR playbooks — phishing response, brute-force auto-block, compromised account containment, malware isolation — and test it on your real alerts in simulate mode.</p>}
          actions={<EuiButton fill onClick={() => history.push('/templates')}>Browse templates</EuiButton>} />
      ) : (
        <EuiBasicTable
          items={data ?? []}
          columns={[
            {
              name: 'Workflow', render: (w: Workflow) => (
                <div>
                  <EuiLink onClick={() => history.push(`/workflows/${w.id}`)}><strong>{w.name}</strong></EuiLink>
                  <EuiText size="xs" color="subdued">{triggerSummary(w.trigger)}</EuiText>
                </div>
              ),
            },
            { name: 'Mode', width: '110px', render: (w: Workflow) => <ModeBadge mode={w.containment} /> },
            { name: 'Enabled', width: '90px', render: (w: Workflow) => <EuiSwitch showLabel={false} label="Enabled" compressed checked={w.enabled} disabled={!canWrite || busy === w.id} onChange={() => toggle(w)} /> },
            { name: 'Steps', width: '70px', render: (w: Workflow) => JSON.stringify(w.steps).split('"type":').length - 1 },
            { field: 'runs_total', name: 'Runs', width: '70px', render: (n?: number) => n ?? 0 },
            { field: 'last_run_at', name: 'Last run', width: '100px', render: (t?: string) => ago(t) },
            { name: 'Updated', width: '150px', render: (w: Workflow) => <EuiText size="xs">{ago(w.updated_at)} by {w.updated_by}</EuiText> },
            {
              name: '', width: '90px', render: (w: Workflow) => (
                <EuiFlexGroup gutterSize="none" responsive={false}>
                  <EuiToolTip content="Edit / test"><EuiButtonEmpty size="xs" iconType="pencil" onClick={() => history.push(`/workflows/${w.id}`)} aria-label="Edit" /></EuiToolTip>
                  <EuiToolTip content="Runs"><EuiButtonEmpty size="xs" iconType="list" onClick={() => history.push(`/runs?workflow=${w.id}`)} aria-label="Runs" /></EuiToolTip>
                </EuiFlexGroup>
              ),
            },
          ]}
        />
      )}
    </>
  );
};

export const TemplatesPage = ({ api, core, canWrite }: { api: WorkflowApi; core: CoreStart; canWrite: boolean }) => {
  const history = useHistory();
  const { data, error } = useAsync(() => api.templates(), []);
  const [preview, setPreview] = useState<Template>();
  const [busy, setBusy] = useState<string>();
  const use = async (t: Template) => {
    setBusy(t.id);
    try {
      const w = await api.fromTemplate(t.id);
      core.notifications.toasts.addSuccess(`Created "${w.name}" — disabled, simulate mode. Test it, then enable.`);
      history.push(`/workflows/${w.id}`);
    } catch (e: any) { core.notifications.toasts.addDanger(e.message); } finally { setBusy(undefined); }
  };
  if (!data) return error ? <ErrorCallout error={error} /> : <Loading />;
  return (
    <>
      <EuiText size="s" color="subdued"><p>Response playbooks modelled on how MDR providers handle the most common incidents, wired to the detections on this platform. Each one is created <strong>disabled</strong> and in <strong>simulate</strong> mode.</p></EuiText>
      <EuiSpacer size="m" />
      <EuiFlexGrid columns={2} gutterSize="m">
        {data.map((t) => (
          <EuiFlexItem key={t.id}>
            <EuiPanel hasBorder paddingSize="m" style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
              <EuiFlexGroup gutterSize="s" alignItems="center" responsive={false}>
                <EuiFlexItem grow={false}><EuiIcon type={t.icon} size="l" /></EuiFlexItem>
                <EuiFlexItem><EuiTitle size="xs"><h3>{t.name}</h3></EuiTitle></EuiFlexItem>
              </EuiFlexGroup>
              <EuiSpacer size="s" />
              <EuiText size="s"><p>{t.summary}</p></EuiText>
              <EuiText size="xs" color="subdued"><p>{t.scenario}</p></EuiText>
              <div style={{ flexGrow: 1 }} />
              <EuiFlexGroup gutterSize="xs" wrap responsive={false}>
                {t.mitre.map((m) => <EuiFlexItem grow={false} key={m}><EuiBadge color="hollow">{m}</EuiBadge></EuiFlexItem>)}
              </EuiFlexGroup>
              <EuiSpacer size="xs" />
              <EuiText size="xs" color="subdued">Trigger: {triggerSummary(t.workflow.trigger)}{t.needs.length ? ` · Needs: ${t.needs.join(', ')}` : ''}</EuiText>
              <EuiSpacer size="s" />
              <EuiFlexGroup gutterSize="s" responsive={false}>
                <EuiFlexItem grow={false}><EuiButton size="s" fill isDisabled={!canWrite} isLoading={busy === t.id} onClick={() => use(t)}>Use template</EuiButton></EuiFlexItem>
                <EuiFlexItem grow={false}><EuiButtonEmpty size="s" iconType="eye" onClick={() => setPreview(t)}>Preview flow</EuiButtonEmpty></EuiFlexItem>
              </EuiFlexGroup>
            </EuiPanel>
          </EuiFlexItem>
        ))}
      </EuiFlexGrid>
      {preview && (
        <EuiFlyout onClose={() => setPreview(undefined)} size="m" ownFocus aria-labelledby="tplTitle">
          <EuiFlyoutHeader hasBorder>
            <EuiTitle size="s"><h2 id="tplTitle">{preview.name}</h2></EuiTitle>
            <EuiText size="s" color="subdued"><p>{preview.scenario}</p></EuiText>
          </EuiFlyoutHeader>
          <EuiFlyoutBody>
            <Flow steps={preview.workflow.steps} mode="view" trigger={preview.workflow.trigger} />
            <EuiSpacer />
            <EuiButton fill isDisabled={!canWrite} isLoading={busy === preview.id} onClick={() => use(preview)}>Use template</EuiButton>
          </EuiFlyoutBody>
        </EuiFlyout>
      )}
    </>
  );
};
