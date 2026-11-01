import React, { useState } from 'react';
import { useHistory, useParams } from 'react-router-dom';
import {
  EuiFlexGroup,
  EuiFlexItem,
  EuiPanel,
  EuiTitle,
  EuiDescriptionList,
  EuiBadge,
  EuiButton,
  EuiButtonEmpty,
  EuiSpacer,
  EuiBasicTable,
  EuiLink,
  EuiConfirmModal,
  EuiFieldText,
  EuiFormRow,
  EuiCallOut,
  EuiText,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, OnlineHealth, OsBadge, StateBadge, fmtTime, ago, CopyableId } from './common';
import { CollectFlyout } from './collect_flyout';
import type { VrFlow } from '../../common';

export const EndpointDetail = ({ api, core }: AppDeps) => {
  const { clientId } = useParams<{ clientId: string }>();
  const history = useHistory();
  const client = useAsync(() => api.client(clientId), [clientId], { intervalMs: 30000 });
  const flows = useAsync(() => api.flows(clientId), [clientId], { intervalMs: 15000 });
  const [collecting, setCollecting] = useState(false);
  const [quarantineConfirm, setQuarantineConfirm] = useState<null | boolean>(null);
  const [labelInput, setLabelInput] = useState('');
  const [busy, setBusy] = useState(false);

  if (client.loading && !client.data) return <Loading text="Loading endpoint…" />;
  if (client.error) return <ErrorCallout error={client.error} />;
  const c = client.data!;
  const quarantined = c.labels.some((l) => l.toLowerCase() === 'quarantine');

  const doQuarantine = async (enable: boolean) => {
    setBusy(true);
    try {
      const { flow_id } = await api.quarantine(c.client_id, enable);
      core.notifications.toasts.addSuccess(`${enable ? 'Quarantine' : 'Release'} flow ${flow_id} scheduled on ${c.hostname}`);
      flows.reload();
      client.reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
      setQuarantineConfirm(null);
    }
  };

  const addLabel = async () => {
    const l = labelInput.trim();
    if (!l) return;
    setBusy(true);
    try {
      client.setData(await api.setLabels(c.client_id, [l], 'set'));
      setLabelInput('');
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
    }
  };
  const removeLabel = async (l: string) => {
    setBusy(true);
    try {
      client.setData(await api.setLabels(c.client_id, [l], 'remove'));
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <EuiButtonEmpty iconType="arrowLeft" size="xs" flush="left" style={{ alignSelf: "flex-start" }} onClick={() => history.push('/endpoints')}>
        Endpoints
      </EuiButtonEmpty>
      <EuiSpacer size="s" />
      <EuiFlexGroup alignItems="center">
        <EuiFlexItem grow={false}>
          <EuiTitle size="m">
            <h2>{c.hostname || c.fqdn || c.client_id}</h2>
          </EuiTitle>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <OnlineHealth online={c.online} label={c.online ? 'online' : `last seen ${ago(c.last_seen_at)}`} />
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <OsBadge os={c.os} />
        </EuiFlexItem>
        {quarantined ? (
          <EuiFlexItem grow={false}>
            <EuiBadge color="danger" iconType="lock">
              QUARANTINED
            </EuiBadge>
          </EuiFlexItem>
        ) : null}
        <EuiFlexItem />
        <EuiFlexItem grow={false}>
          <EuiButton fill iconType="play" onClick={() => setCollecting(true)}>
            Collect artifacts
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          {quarantined ? (
            <EuiButton color="success" iconType="lockOpen" onClick={() => setQuarantineConfirm(false)} isLoading={busy}>
              Release quarantine
            </EuiButton>
          ) : (
            <EuiButton color="danger" iconType="lock" onClick={() => setQuarantineConfirm(true)} isLoading={busy}>
              Quarantine
            </EuiButton>
          )}
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiFlexGroup>
        <EuiFlexItem grow={1}>
          <EuiPanel hasBorder hasShadow={false}>
            <EuiTitle size="xs">
              <h3>Endpoint</h3>
            </EuiTitle>
            <EuiSpacer size="s" />
            <EuiDescriptionList
              type="column"
              compressed
              listItems={[
                { title: 'Client ID', description: <CopyableId id={c.client_id} /> },
                { title: 'FQDN', description: c.fqdn || '—' },
                { title: 'OS release', description: c.release || '—' },
                { title: 'Last IP', description: c.last_ip || '—' },
                { title: 'Agent version', description: c.agent_version || '—' },
                { title: 'First seen', description: fmtTime(c.first_seen_at) },
                { title: 'Last seen', description: fmtTime(c.last_seen_at) },
              ]}
            />
          </EuiPanel>
        </EuiFlexItem>
        <EuiFlexItem grow={1}>
          <EuiPanel hasBorder hasShadow={false}>
            <EuiTitle size="xs">
              <h3>Labels</h3>
            </EuiTitle>
            <EuiSpacer size="s" />
            <div>
              {c.labels.length ? (
                c.labels.map((l) => (
                  <EuiBadge key={l} color="hollow" iconType="cross" iconSide="right" iconOnClick={() => removeLabel(l)} iconOnClickAriaLabel={`Remove ${l}`}>
                    {l}
                  </EuiBadge>
                ))
              ) : (
                <EuiText size="s" color="subdued">
                  No labels. Labels drive hunt targeting (e.g. <code>servers</code>, <code>finance</code>).
                </EuiText>
              )}
            </div>
            <EuiSpacer size="s" />
            <EuiFormRow display="rowCompressed">
              <EuiFlexGroup gutterSize="s">
                <EuiFlexItem>
                  <EuiFieldText compressed placeholder="new label" value={labelInput} onChange={(e) => setLabelInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && addLabel()} />
                </EuiFlexItem>
                <EuiFlexItem grow={false}>
                  <EuiButton size="s" onClick={addLabel} isLoading={busy} isDisabled={!labelInput.trim()}>
                    Add
                  </EuiButton>
                </EuiFlexItem>
              </EuiFlexGroup>
            </EuiFormRow>
          </EuiPanel>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <EuiPanel hasBorder hasShadow={false}>
        <EuiFlexGroup alignItems="center">
          <EuiFlexItem>
            <EuiTitle size="xs">
              <h3>Collections</h3>
            </EuiTitle>
          </EuiFlexItem>
          <EuiFlexItem grow={false}>
            <EuiButtonEmpty size="xs" iconType="refresh" onClick={flows.reload} isLoading={flows.loading}>
              Refresh
            </EuiButtonEmpty>
          </EuiFlexItem>
        </EuiFlexGroup>
        <ErrorCallout error={flows.error} />
        <EuiBasicTable<VrFlow>
          items={flows.data ?? []}
          loading={flows.loading && !flows.data}
          columns={[
            {
              field: 'session_id',
              name: 'Flow',
              render: (id: string) => (
                <EuiLink onClick={() => history.push(`/endpoints/${c.client_id}/flows/${id}`)} style={{ fontFamily: 'monospace' }}>
                  {id}
                </EuiLink>
              ),
            },
            { field: 'artifacts', name: 'Artifacts', render: (a: string[]) => a.join(', ') },
            { field: 'state', name: 'State', render: (s: string) => <StateBadge state={s} /> },
            { field: 'total_collected_rows', name: 'Rows', align: 'right' },
            { field: 'total_uploaded_files', name: 'Files', align: 'right' },
            { field: 'creator', name: 'By' },
            { field: 'create_time', name: 'Created', render: fmtTime },
          ]}
          noItemsMessage="No collections on this endpoint yet."
        />
      </EuiPanel>
      {collecting ? (
        <CollectFlyout
          api={api}
          core={core}
          target={{ clientId: c.client_id, hostname: c.hostname, os: c.os }}
          onClose={() => setCollecting(false)}
          onStarted={(flowId) => {
            setCollecting(false);
            history.push(`/endpoints/${c.client_id}/flows/${flowId}`);
          }}
        />
      ) : null}
      {quarantineConfirm !== null ? (
        <EuiConfirmModal
          title={quarantineConfirm ? `Quarantine ${c.hostname}?` : `Release ${c.hostname} from quarantine?`}
          onCancel={() => setQuarantineConfirm(null)}
          onConfirm={() => doQuarantine(quarantineConfirm)}
          cancelButtonText="Cancel"
          confirmButtonText={quarantineConfirm ? 'Quarantine endpoint' : 'Release endpoint'}
          buttonColor={quarantineConfirm ? 'danger' : 'primary'}
          isLoading={busy}
        >
          {quarantineConfirm ? (
            <EuiCallOut color="warning" iconType="alert" size="s" title="Network isolation">
              <p>
                Digital Forensics will apply a host firewall policy that blocks all traffic except to the Digital Forensics server, so the endpoint stays
                reachable for forensics but nothing else. The Wazuh agent will lose contact with the manager until released.
              </p>
            </EuiCallOut>
          ) : (
            <p>The isolation policy will be removed and normal network access restored.</p>
          )}
        </EuiConfirmModal>
      ) : null}
    </>
  );
};
