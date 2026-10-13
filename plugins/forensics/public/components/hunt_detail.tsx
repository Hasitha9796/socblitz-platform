import React, { useEffect, useState } from 'react';
import { useHistory, useParams } from 'react-router-dom';
import { EuiButtonEmpty, EuiFlexGroup, EuiFlexItem, EuiTitle, EuiSpacer, EuiTabbedContent, EuiDescriptionList, EuiButton, EuiSelect, EuiPanel } from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout, Loading, StateBadge, ResultsTable, fmtTime, CopyableId } from './common';

export const HuntDetail = ({ api, core }: AppDeps) => {
  const { huntId } = useParams<{ huntId: string }>();
  const history = useHistory();
  const hunts = useAsync(() => api.hunts(), [huntId], { intervalMs: 15000 });
  const hunt = hunts.data?.find((h) => h.hunt_id === huntId);
  const [artifact, setArtifact] = useState('');
  useEffect(() => {
    if (!artifact && hunt?.artifacts.length) setArtifact(hunt.artifacts[0]);
  }, [hunt, artifact]);
  const withResults = hunt?.total_clients_with_results ?? 0;
  const results = useAsync(() => api.huntResults(huntId, artifact), [huntId, artifact, withResults]);
  const flows = useAsync(() => api.huntFlows(huntId), [huntId, withResults]);
  const [busy, setBusy] = useState(false);

  if (hunts.loading && !hunts.data) return <Loading text="Loading hunt…" />;
  if (hunts.error) return <ErrorCallout error={hunts.error} />;
  if (!hunt) return <ErrorCallout error={`Hunt ${huntId} not found`} />;

  const toggle = async () => {
    setBusy(true);
    try {
      await api.updateHunt(huntId, hunt.state === 'RUNNING' ? 'stop' : 'start');
      hunts.reload();
    } catch (e: any) {
      core.notifications.toasts.addDanger(e.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <EuiButtonEmpty iconType="arrowLeft" size="xs" flush="left" style={{ alignSelf: "flex-start" }} onClick={() => history.push('/hunts')}>
        Hunts
      </EuiButtonEmpty>
      <EuiSpacer size="s" />
      <EuiFlexGroup alignItems="center">
        <EuiFlexItem grow={false}>
          <EuiTitle size="m">
            <h2>{hunt.hunt_description || hunt.hunt_id}</h2>
          </EuiTitle>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <StateBadge state={hunt.state} />
        </EuiFlexItem>
        <EuiFlexItem />
        <EuiFlexItem grow={false}>
          <EuiButton size="s" color={hunt.state === 'RUNNING' ? 'danger' : 'primary'} iconType={hunt.state === 'RUNNING' ? 'stop' : 'play'} onClick={toggle} isLoading={busy}>
            {hunt.state === 'RUNNING' ? 'Stop hunt' : 'Start hunt'}
          </EuiButton>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="s" />
      <EuiPanel hasBorder hasShadow={false} paddingSize="s">
        <EuiDescriptionList
          type="inline"
          compressed
          listItems={[
            { title: 'Hunt', description: <CopyableId id={hunt.hunt_id} /> },
            { title: 'Artifacts', description: hunt.artifacts.join(', ') },
            { title: 'Scheduled', description: String(hunt.total_clients_scheduled) },
            { title: 'With results', description: String(hunt.total_clients_with_results) },
            { title: 'Errors', description: String(hunt.total_clients_with_errors) },
            { title: 'Created', description: fmtTime(hunt.create_time) },
            { title: 'Expires', description: fmtTime(hunt.expires) },
            { title: 'By', description: hunt.creator || '—' },
          ]}
        />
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
                {hunt.artifacts.length > 1 ? (
                  <EuiSelect compressed prepend="Artifact" options={hunt.artifacts.map((a) => ({ value: a, text: a }))} value={artifact || hunt.artifacts[0]} onChange={(e) => setArtifact(e.target.value)} />
                ) : null}
                <EuiSpacer size="s" />
                <ErrorCallout error={results.error} />
                {results.loading && !results.data ? <Loading /> : <ResultsTable result={results.data} emptyText="No results yet — endpoints report as they check in." />}
              </>
            ),
          },
          {
            id: 'flows',
            name: `Endpoints${flows.data ? ` (${flows.data.total})` : ''}`,
            content: (
              <>
                <EuiSpacer size="s" />
                <ErrorCallout error={flows.error} />
                <ResultsTable result={flows.data} emptyText="No endpoint has picked up this hunt yet." />
              </>
            ),
          },
        ]}
      />
    </>
  );
};
