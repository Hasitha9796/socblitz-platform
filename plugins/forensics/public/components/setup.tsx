import React from 'react';
import { EuiSteps, EuiCodeBlock, EuiText, EuiCallOut, EuiSpacer, EuiDescriptionList, EuiButton, EuiPanel, EuiTitle } from '@elastic/eui';
import type { AppDeps } from './app';
import { useAsync, ErrorCallout } from './common';

export const Setup = ({ api }: AppDeps) => {
  const status = useAsync(() => api.status(), []);
  const s = status.data;
  return (
    <>
      <EuiPanel hasBorder hasShadow={false}>
        <EuiTitle size="xs">
          <h3>Connection</h3>
        </EuiTitle>
        <EuiSpacer size="s" />
        <ErrorCallout error={status.error} />
        {s ? (
          <>
            {s.connected ? (
              <EuiCallOut color="success" iconType="check" size="s" title={`Connected to Digital Forensics ${s.server_version ?? ''} at ${s.api_endpoint}`} />
            ) : s.configured ? (
              <EuiCallOut color="danger" iconType="alert" size="s" title="API config found but the server can't be reached">
                <p>{s.error}</p>
              </EuiCallOut>
            ) : (
              <EuiCallOut color="warning" iconType="wrench" size="s" title="Not configured yet — follow the steps below." />
            )}
            <EuiSpacer size="s" />
            <EuiDescriptionList
              type="column"
              compressed
              listItems={[
                { title: 'API config file', description: <code>{s.api_config_path}</code> },
                { title: 'API endpoint', description: s.api_endpoint ?? '—' },
                { title: 'Clients', description: s.clients_total !== undefined ? `${s.clients_total} (${s.clients_online} online)` : '—' },
              ]}
            />
          </>
        ) : null}
        <EuiSpacer size="s" />
        <EuiButton size="s" iconType="refresh" onClick={status.reload} isLoading={status.loading}>
          Re-check
        </EuiButton>
      </EuiPanel>
      <EuiSpacer size="l" />
      <EuiSteps
        steps={[
          {
            title: 'Install the Digital Forensics server next to the Wazuh manager',
            children: (
              <EuiText size="s">
                <p>On the SocBlitz server, from the install repo:</p>
                <EuiCodeBlock language="bash" isCopyable>{`sudo ./forensics-server/install-forensics-server.sh`}</EuiCodeBlock>
                <p>
                  It downloads the pinned Digital Forensics release, generates the server config (clients on <code>:8000</code>, API on <code>127.0.0.1:8001</code>, GUI on <code>127.0.0.1:8889</code>), installs a systemd
                  service, creates an admin GUI user, and writes the API client config this dashboard reads to <code>/etc/socblitz/forensics/api.config.yaml</code>.
                </p>
              </EuiText>
            ),
          },
          {
            title: 'Point the dashboard at it (done by the installer on a single-node setup)',
            children: (
              <EuiText size="s">
                <EuiCodeBlock language="yaml" isCopyable>{`# /etc/wazuh-dashboard/opensearch_dashboards.yml
socblitz_forensics.apiConfigPath: /etc/socblitz/forensics/api.config.yaml`}</EuiCodeBlock>
                <p>
                  On a distributed install, copy the api.config.yaml from the Digital Forensics host to the dashboard host and change <code>api_connection_string</code> in it to the Digital Forensics host&apos;s
                  address (the API port must then listen on a reachable interface). Restart <code>wazuh-dashboard</code>.
                </p>
              </EuiText>
            ),
          },
          {
            title: 'Build the endpoint bundle and rebuild the Wazuh agent with it',
            children: (
              <EuiText size="s">
                <EuiCodeBlock language="bash" isCopyable>{`sudo ./forensics-server/build-agent-bundle.sh`}</EuiCodeBlock>
                <p>
                  That repacks the official Digital Forensics client binaries for Windows, Linux and macOS with <em>this</em> server&apos;s client config embedded, into{' '}
                  <code>forensics-server/agent-bundle/</code>. Ship them inside your Wazuh agent package so every endpoint gets both — see <code>forensics-server/README.md</code> for the
                  MSI/deb/rpm/pkg packaging notes and the service names. Once an endpoint enrols, it shows up next to its Wazuh agent under Endpoints.
                </p>
              </EuiText>
            ),
          },
        ]}
      />
    </>
  );
};
