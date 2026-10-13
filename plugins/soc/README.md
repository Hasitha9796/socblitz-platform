# SocBlitz SOC Overview (`socblitzSoc`)

A single-screen SOC console for the dashboard, in its own **SOC** section at
the top of the left navigation (`/app/socblitz-soc`). Always dark, built for a wall
screen (⛶ = full screen).

| Panel | Source |
|---|---|
| KPI strip: alerts/min (+30 min sparkline), alerts in range, critical (level 12-15), high (8-11), open cases, agents active/total, distinct source IPs, stored alerts | alerts pattern, `wazuh-case-management-cases`, Wazuh API `/agents/summary/status` |
| Health lights: indexer (cluster status), ingest (newest alert age ≤5 min ok, ≤30 warn), manager (API reachable), agents | cluster health, alerts, Wazuh API |
| Attack map: sources geolocated by `GeoLocation.location`, grouped by place, colour = max rule level, arcs to HQ for the 20 busiest | `data.srcip` terms + GeoLocation |
| Live alert stream (5 s poll, min-level filter, pause, click → flyout with full JSON) | newest alerts |
| Alerts over time (stacked by severity, low hidden by default; line = total volume, right axis) | date histogram |
| Top attacker IPs (external only) | `data.srcip` terms |
| MITRE ATT&CK coverage: 14 tactic columns; a technique sits under every tactic ATT&CK assigns it (manager MITRE DB, cached 24 h; falls back to the alert's own tactics) | `rule.mitre.id` terms + Wazuh API `/mitre/*` |

Ranges 1h / 6h / 24h / 7d (remembered per browser); overview refreshes every 30 s.

**Permissions.** Alert, case and single-alert reads use the *calling user's*
OpenSearch session, so index permissions apply. Only the cluster-health probe
and the Wazuh API lookups (agent counts, MITRE DB) use server credentials
(`wazuh.yml` hosts entry), and they return aggregates only. `/api/socblitz_soc/alert`
refuses indices outside the alerts pattern.

**Config** (`opensearch_dashboards.yml`, only after the plugin is installed):
`socblitz_soc.alertsPattern` (default: `pattern:` from wazuh.yml), `socblitz_soc.casesIndex`,
`socblitz_soc.hqLabel` / `hqLat` / `hqLon` (default Sydney HQ).

**World map** is an embedded 1.5° dot grid of Natural Earth 110 m land
(`public/components/world.ts`), so no tiles and no network access are needed.

Build: `./build.sh` → bump the version (the installer skips same-version zips) →
`sudo ../install-plugins.sh`. `yarn build` does not type-check; see the UEBA /
Patch READMEs for running tsc 5.4 in the builder image.
