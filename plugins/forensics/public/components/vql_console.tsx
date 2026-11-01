import React, { useState } from 'react';
import { EuiTextArea, EuiButton, EuiFlexGroup, EuiFlexItem, EuiSpacer, EuiText, EuiCallOut, EuiButtonEmpty, EuiFieldNumber, EuiFormRow } from '@elastic/eui';
import type { AppDeps } from './app';
import { ErrorCallout, ResultsTable } from './common';
import type { QueryResult } from '../../common';

const EXAMPLES: Array<{ label: string; vql: string }> = [
  { label: 'Clients', vql: 'SELECT client_id, os_info.hostname AS hostname, os_info.system AS os, last_ip, labels, timestamp(epoch=last_seen_at) AS last_seen FROM clients()' },
  { label: 'Server info', vql: 'SELECT * FROM info()' },
  { label: 'Recent hunts', vql: 'SELECT hunt_id, hunt_description, state, stats FROM hunts() ORDER BY create_time DESC LIMIT 20' },
  { label: 'Artifacts by name', vql: 'SELECT name, description FROM artifact_definitions() WHERE name =~ "Persistence"' },
  { label: 'Server audit log', vql: 'SELECT * FROM audit() LIMIT 100' },
];

export const VqlConsole = ({ api, config }: AppDeps) => {
  const [vql, setVql] = useState(EXAMPLES[0].vql);
  const [maxRows, setMaxRows] = useState(500);
  const [result, setResult] = useState<QueryResult | undefined>();
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  if (!config.allowRawVql) {
    return <EuiCallOut title="The VQL console is disabled" color="warning" iconType="lock">Set <code>socblitz_forensics.allowRawVql: true</code> in opensearch_dashboards.yml to enable it.</EuiCallOut>;
  }

  const run = async () => {
    setRunning(true);
    setError(null);
    try {
      setResult(await api.vql(vql, {}, maxRows));
    } catch (e: any) {
      setError(e.message);
      setResult(undefined);
    } finally {
      setRunning(false);
    }
  };

  return (
    <>
      <EuiText size="s" color="subdued">
        Runs VQL on the Digital Forensics <em>server</em> with the dashboard&apos;s API identity — the same power as the Digital Forensics notebook. Server-side plugins only (clients, flows, hunts, artifacts, audit…); to run something on an endpoint, collect an artifact.
      </EuiText>
      <EuiSpacer size="s" />
      <div>
        {EXAMPLES.map((e) => (
          <EuiButtonEmpty key={e.label} size="xs" onClick={() => setVql(e.vql)}>
            {e.label}
          </EuiButtonEmpty>
        ))}
      </div>
      <EuiTextArea fullWidth rows={6} value={vql} onChange={(e) => setVql(e.target.value)} style={{ fontFamily: 'monospace', fontSize: 13 }} onKeyDown={(e) => (e.ctrlKey || e.metaKey) && e.key === 'Enter' && run()} />
      <EuiSpacer size="s" />
      <EuiFlexGroup alignItems="center" gutterSize="s">
        <EuiFlexItem grow={false}>
          <EuiButton fill size="s" iconType="play" onClick={run} isLoading={running}>
            Run (Ctrl+Enter)
          </EuiButton>
        </EuiFlexItem>
        <EuiFlexItem grow={false}>
          <EuiFormRow display="rowCompressed">
            <EuiFieldNumber compressed prepend="Max rows" value={maxRows} min={1} max={20000} onChange={(e) => setMaxRows(Number(e.target.value) || 500)} />
          </EuiFormRow>
        </EuiFlexItem>
      </EuiFlexGroup>
      <EuiSpacer size="m" />
      <ErrorCallout error={error} title="Query failed" />
      <ResultsTable result={result} emptyText="Query returned no rows." />
    </>
  );
};
