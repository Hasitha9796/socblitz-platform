# socblitzForensics — the "Forensics" dashboard app

An OpenSearch Dashboards plugin that puts Digital Forensics's DFIR capability in
the SocBlitz dashboard, under its own **SocBlitz Forensics** nav category:

- **Overview** — fleet health: Digital Forensics clients (total/online), Wazuh
  agents with and without a forensics client, running hunts.
- **Endpoints** — every Wazuh agent (from `wazuh-monitoring-*`) joined with
  its Digital Forensics client by hostname → FQDN → IP, so gaps in coverage are
  obvious. Per endpoint: collect artifacts, open.
- **Endpoint** — details, labels (drive hunt targeting), one-click
  **Quarantine / Release** (Digital Forensics's `*.Remediation.Quarantine`
  artifacts), collection history.
- **Collection** — live results table (searchable, sortable, per artifact),
  logs, uploaded files, raw flow record; cancel while running.
- **Hunts** — fleet-wide collections with label/OS targeting and expiry;
  progress, per-endpoint flows, merged results.
- **Artifacts** — browse/search every artifact the server knows, with
  parameters and the YAML definition.
- **VQL console** — run server-side VQL with the dashboard's identity
  (switch off with `socblitz_forensics.allowRawVql: false`).
- **Setup** — connection status and the install steps.

## Shared with SocBlitz Agents

Since 1.1.0 this plugin exposes its Digital Forensics connection as a **server
setup contract** (`server/types.ts` → `SocBlitzForensicsPluginSetup`): the API
client, the VQL operations and the Wazuh-agent join. The **socblitzAgents** plugin
takes it as an optional dependency and builds its RMM endpoint-management
features (remote shell, files, processes, services, script runs, resource
monitoring) on top, so there is exactly one gRPC/mTLS API identity and
connection to the Digital Forensics server, owned here. Installing socblitzAgents is
optional and does not change anything about the Forensics app.

## How it talks to Digital Forensics

Server side only, over Digital Forensics's **gRPC API with mutual TLS** — the
same channel `pyvelociraptor` uses. It reads the API client config the
server generated (`/etc/socblitz/forensics/api.config.yaml` by
default), overrides the TLS name to `VelociraptorServer` as the API cert
requires, and runs every operation as VQL through the single streaming
`Query` RPC. `server/velociraptor/api.proto` is a minimal, field-number-exact
subset of the upstream proto, so no generated code or proto tree is bundled.

User input never gets spliced into VQL: it travels in the query `env` and is
decoded inside VQL (`parse_json_array`, `parse_json`).

Wazuh agents come from the indexer's `wazuh-monitoring-*` index with the
caller's own OpenSearch session, so the security plugin's index permissions
apply and no Wazuh API credentials are involved.

## Configuration (`/etc/wazuh-dashboard/opensearch_dashboards.yml`)

```yaml
socblitz_forensics.apiConfigPath: /etc/socblitz/forensics/api.config.yaml  # default
socblitz_forensics.orgId: ""                    # multi-org Digital Forensics servers only
socblitz_forensics.wazuhMonitoringPattern: wazuh-monitoring-*
socblitz_forensics.queryTimeoutSeconds: 60
socblitz_forensics.onlineThresholdSeconds: 300  # client shown offline after this silence
socblitz_forensics.allowRawVql: true
```

All keys are optional. Don't add any of them before the plugin is installed:
OSD refuses to start on config keys it doesn't know.

## Building

```bash
./build.sh          # Docker; first run bootstraps OSD 2.19.5 (slow), later runs are minutes
# -> ../socblitzForensics-2.19.5-1.0.0.zip
sudo ../install-plugins.sh
```

The zip must be built for the exact dashboard version in
`opensearch_dashboards.json` (`opensearchDashboardsVersion`); after a Wazuh
upgrade bump that, rebuild, and `install-plugins.sh` swaps it in.

## Layout

```
common/                shared types + constants (API base, nav category)
server/
  index.ts             config schema
  plugin.ts            wires the client + routes
  velociraptor/        gRPC client (client.ts) + minimal api.proto
  services/vql.ts      every Digital Forensics operation, as VQL
  services/wazuh_agents.ts  wazuh-monitoring-* reader + correlation
  routes/index.ts      REST API under /api/socblitz_forensics
public/
  plugin.ts            registers the app in the SocBlitz Forensics category
  services/api.ts      typed client for the REST API
  components/          one file per page + collect_flyout (shared form) + common
```
