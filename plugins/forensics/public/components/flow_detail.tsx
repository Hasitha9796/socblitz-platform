import React, { useEffect, useState } from 'react';
import { useHistory, useParams } from 'react-router-dom';
import {
  EuiButtonEmpty,
  EuiFlexGroup,
  EuiFlexItem,
  EuiTitle,
  EuiSpacer,
  EuiTabbedContent,
  EuiDescriptionList,
  EuiButton,
  EuiSelect,
  EuiCodeBlock,
  EuiPanel,
  EuiText,
} from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, StateBadge, ResultsTable, fmtTime, CopyableId } from './common';

export const FlowDetail = ({ api, core }: AppDeps) => {
  const { clientId, flowId } = useParams<{ clientId: string; flowId: string }>();
  const history = useHistory();
  const flow = useAsync(() => api.flow(clientId, flowId), [clientId, flowId], { intervalMs: 5000 });
  const [artifact, setArtifact] = useState('');
  const state = flow.data?.state;
  const results = useAsync(() => api.flowResults(clientId, flowId, artifact), [clientId, flowId, artifact, state]);
  const logs = useAsync(() => api.flowLogs(clientId, flowId), [clientId, flowId, state]);
  const uploads = useAsync(() => api.flowUploads(clientId, flowId), [clientId, flowId, state]);
  const [cancelling, setCancelling] = useState(false);

  const withResults: string[] = flow.data?.raw?.artifacts_with_results ?? [];
  useEffect(() => {
    if (!artifact && withResults.length) setArtifact(withResults[0]);
  }, [withResults, artifact]);

  if (flow.loading && !flow.data) return <Loading text="Loading collection…" />;
  if (flow.error) return <ErrorCallout error={flow.error} />;
  const f = flow.data!;

  const cancel = async () => {
    setCancelling(true);
    try {
      await api.cancelFlow(clientId, flowId);
      core.notifications.toasts.addSuccess('Collection cancelled');
      flow.reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setCancelling(false);
    }
  };

  return (
    <>
      <EuiButtonEmpty iconType="arrowLeft" size="xs" flush="left" style={{ alignSelf: "flex-start" }} onClick={() => history.push(`/endpoints/${clientId}`)}>
        Endpoint
      </EuiButtonEmpty>
      <EuiSpacer size="s" />
      <EuiFlexGroup alignItems="center">
        <EuiFlexItem grow={false}>
          <EuiTitle size="m">
            <h2>{f.artifacts.join(', ') || 'Collection'}</h2>
          </EuiTitle>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <StateBadge state={f.state} />
        </EuiFlexItem>
        <EuiFlexItem />
        {f.state === 'RUNNING' ? (
          <EuiFlexItem grow={false}>
            <EuiButton color="danger" size="s" iconType="stop" onClick={cancel} isLoading={cancelling}>
              Cancel
            </EuiButton>
          </EuiFlexItem>
        ) : null}
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiPanel hasBorder hasShadow={false} paddingSize="s">
        <EuiDescriptionList
          type="inline"
          compressed
          listItems={[
            { title: 'Flow', description: <CopyableId id={f.session_id} /> },
            { title: 'Created', description: fmtTime(f.create_time) },
            { title: 'Last active', description: fmtTime(f.active_time) },
            { title: 'By', description: f.creator || '—' },
            { title: 'Rows', description: String(f.total_collected_rows) },
            { title: 'Files', description: String(f.total_uploaded_files) },
          ]}
        />
        {f.status ? (
          <EuiText size="xs" color="danger">
            {f.status}
          </EuiText>
        ) : null}
      </EuiPanel>
      <EuiSpacer size="m" />
      <EuiTabbedContent
        tabs={[
          {
            id: 'results',
            name: `Results${results.data ? ` (${results.data.total})` : ''}`,
            content: (
              <>
                <EuiSpacer size="s" />
                {withResults.length > 1 ? (
                  <EuiSelect
                    compressed
                    prepend="Artifact"
                    options={withResults.map((a) => ({ value: a, text: a }))}
                    value={artifact || withResults[0]}
                    onChange={(e) => setArtifact(e.target.value)}
                  />
                ) : null}
                <EuiSpacer size="s" />
                <ErrorCallout error={results.error} />
                {results.loading && !results.data ? <Loading /> : <ResultsTable result={results.data} emptyText={f.state === 'RUNNING' ? 'Waiting for the endpoint…' : 'No results.'} />}
              </>
            ),
          },
          {
            id: 'logs',
            name: 'Logs',
            content: (
              <>
                <EuiSpacer size="s" />
                <ErrorCallout error={logs.error} />
                {logs.data?.rows.length ? (
                  <EuiCodeBlock fontSize="s" paddingSize="s" overflowHeight={480} isCopyable>
                    {logs.data.rows.map((r: any) => `${r.client_time ? new Date(Number(r.client_time) * 1000).toISOString() : ''} ${r.level ? `[${r.level}]` : ''} ${r.message ?? r.log ?? JSON.stringify(r)}`).join('\n')}
                  </EuiCodeBlock>
                ) : (
                  <EuiText size="s" color="subdued">No log lines.</EuiText>
                )}
              </>
            ),
          },
          {
            id: 'uploads',
            name: `Files${uploads.data ? ` (${uploads.data.total})` : ''}`,
            content: (
              <>
                <EuiSpacer size="s" />
                <EuiText size="xs" color="subdued">
                  Collected files are stored on the Digital Forensics server; download them from its GUI (Collected artifacts → Uploaded files) or fetch them with the VQL console.
                </EuiText>
                <EuiSpacer size="s" />
                <ErrorCallout error={uploads.error} />
                <ResultsTable result={uploads.data} emptyText="No files were uploaded." />
              </>
            ),
          },
          {
            id: 'raw',
            name: 'Raw',
            content: (
              <>
                <EuiSpacer size="s" />
                <EuiCodeBlock language="json" fontSize="s" paddingSize="s" overflowHeight={600} isCopyable>
                  {JSON.stringify(f.raw, null, 2)}
                </EuiCodeBlock>
              </>
            ),
          },
        ]}
      />
    </>
  );
};
