# Bundled dashboard plugins

Every `*.zip` in this folder is an OpenSearch Dashboards plugin that gets
installed into the Wazuh dashboard automatically:

- on first install, by `install/01-single-node-ubuntu.sh` (through the
  branding script), or on a split install by running the branding script on
  the dashboard host (`install/02-distributed-ubuntu.md`, section 3);
- after every `wazuh-dashboard` upgrade, by the apt hook;
- any time by hand: `sudo ./install-plugins.sh`.

`install-plugins.sh` is idempotent — a plugin already installed at the same
version is left alone, an older version is replaced. Besides installing the
zips it:

- grants the dashboard's internal user `kibanaserver` read on the alerts
  index through the additive role `socblitz_dashboard_alerts_reader`, because the
  UEBA engine reads alerts as that user and the stock security config only
  allows `wazuh-*` (matters when `install/configure-alerts-index.sh` gave the
  alerts a custom prefix). This needs the indexer admin certificate; on a
  dashboard-only host it warns instead — do it from an indexer node
  (`install/02-distributed-ubuntu.md`, section 3a);
- makes the SOC Overview (`/app/socblitz-soc`) the page users land on after login,
  by swapping `uiSettings.overrides.defaultRoute` in
  `/etc/wazuh-dashboard/opensearch_dashboards.yml` — only when it still has the
  stock `/app/wz-home` (or is unset), so a route you chose by hand is kept.

### The staged copy in /opt/socblitz/plugins

The apt hook does **not** run this folder — it runs the copy that
`branding/apply-socblitz-branding.sh` staged in
`/opt/socblitz/plugins/` the last time it was run from the repo. So after
building a new zip, re-run the branding script from the repo (it deletes the
previously staged zips, then copies this folder), or copy the folder there
yourself. Otherwise the next `wazuh-dashboard` upgrade re-installs whatever
older versions are still staged.

### Rebuilding a SocBlitz plugin

Every `socblitz*` plugin has a Dockerized build next to its source
(`<dir>/build.sh`, output `socblitz<Name>-2.19.5-<version>.zip` in this folder):

1. edit the source, run `<dir>/build.sh`;
2. **bump `version`** in `<dir>/opensearch_dashboards.json` (and
   `package.json`) — `install-plugins.sh` skips a zip whose version is
   already installed, so a rebuild at the same version is never deployed;
3. delete the previous zip of that plugin from this folder, then
   `sudo ./install-plugins.sh` and re-stage (above).

The plugin-helpers build does not type-check; see each plugin's README
("Building") for the `tsc` check.

## Current plugins

| Zip | Plugin | Built for | Source |
|---|---|---|---|
| `wazuhCaseManagement-2.19.5-4.14.7.zip` | Case management / incident response (cases, Kanban, alert linking, auto-monitor rules, notifications, escalation, external API) | OSD 2.19.5 / Wazuh 4.14.7 | https://github.com/Hasitha9796/wazuh-case-management |
| `socblitzForensics-2.19.5-1.1.3.zip` | **Digital Forensics** — DFIR in the dashboard: endpoints joined with Wazuh agents, artifact collection, hunts, quarantine, VQL console (needs the server from `../forensics-server/`) | OSD 2.19.5 | `./forensics/` in this repo — rebuild with `forensics/build.sh` (Docker) |
| `socblitzAgents-2.19.5-1.1.6.zip` | **SocBlitz Agents** — enrolled agents, SocBlitz Agent deployment (from `../agent/dist`), group configuration, **and RMM-style endpoint management**: remote shell (via scripts), file browser, live task/service manager, syscollector inventory, fleet resource monitoring with Wazuh alerts, and a script library with scheduled jobs. Replaces the stock Agents management menu. Writes are limited to `socblitz_agents.writeRoles` (default `["all_access"]`) | OSD 2.19.5 | `./socblitz-agents/` in this repo — rebuild with `socblitz-agents/build.sh` (Docker) |
| `socblitzUeba-2.19.5-1.0.3.zip` | **UEBA** — user & entity behaviour analytics in the **Analytics** nav section: 0–100 risk score per user/host/source IP recomputed every 15 min from the alerts, anomalies against a 30-day baseline (new host/user/country, unusual hour, volume spike, new rule, GeoIP-pack flags), watchlist, Wazuh alerts (rules 100700–100719). Best with the GeoIP enrichment from `../tuning/geoip/` on the manager | OSD 2.19.5 | `./ueba/` in this repo — rebuild with `ueba/build.sh` (Docker) |
| `socblitzPatch-2.19.5-1.0.4.zip` | **Vulnerability & Patch** — CVE exposure from the Wazuh vulnerability detector joined with the updates each endpoint can install (apt/dnf/zypper/apk/Windows Update/macOS over SocBlitz Forensics), patch jobs with schedules and reboot policies, per-host compliance score, patch SLAs, Wazuh alerts (rules 100800–100819). Own "SocBlitz Vulnerability" nav section. Endpoint scans and patching need `socblitzForensics` (registers the `SocBlitz.Patch.Exec` Digital Forensics artifact); without it only the CVE side works | OSD 2.19.5 | `./patch/` in this repo — rebuild with `patch/build.sh` (Docker) |
| `socblitzSoc-2.19.5-1.0.4.zip` | **SOC Overview** — one-screen operations console (own "SOC" nav section at the top): alerts/min sparkline, severity KPIs, open cases, agents, platform health lights, GeoIP attack map with arcs to HQ, live alert stream with alert flyout, alerts over time, top attacker IPs and a MITRE ATT&CK coverage matrix; everything drills into Discover. Alert reads run as the logged-in user. HQ position: `socblitz_soc.hqLat/hqLon/hqLabel` (default Sydney). Landing page after login (see above) | OSD 2.19.5 | `./soc/` in this repo — rebuild with `soc/build.sh` (Docker) |
| `socblitzWorkflow-2.19.5-1.0.5.zip` | **Workflows** — SOAR-style response playbooks in the SOC nav section: alert triggers (rules/groups/level/query + throttle), enrichment (GeoIP, UEBA, alert history, endpoint, threat intel), if/else, analyst approvals with timeouts, containment (Wazuh active response IP block / account disable, Digital Forensics isolate / evidence collection), Case Management cases with de-duplication + IOCs + the alert linked, Slack/Teams/webhook, UEBA watchlist; simulate vs live mode, protected IPs/accounts/agents, budgets, kill switch, 8 MDR templates, audit alerts 100400-100422. Needs `../tuning/workflow/install-workflow-ar.sh` on the manager for live blocks | OSD 2.19.5 | `./workflow/` in this repo — rebuild with `workflow/build.sh` (Docker); unit tests `workflow/test/run-unit-tests.sh` |
| `socblitzAnalyst-2.19.5-1.0.1.zip` | **AI Analyst** — autonomous Tier-1 analyst in the SOC nav section: groups new alerts (level ≥ 7 by default) into incidents per rule + agent + source IP / user, investigates each with Claude (Anthropic API) using read-only tools (alert search, agent baseline, UEBA, GeoIP, threat intel, past decisions incl. analyst corrections), closes false positives / benign at high confidence, opens or reuses a Case Management case for true positives / suspicious (alerts, IOCs, AI report) and emails the affected client through Case Management's SMTP relay; shadow vs active mode, never-auto-close level, precedent reuse, hourly + daily-$ budgets, analyst feedback loop, audit alerts 100500-100511. Needs an Anthropic API key, clients mapped, and SMTP set in Case Management | OSD 2.19.5 | `./analyst/` in this repo — rebuild with `analyst/build.sh` (Docker); unit tests `analyst/test/run-unit-tests.sh` |

## Version safety — read this before upgrading Wazuh

An OSD plugin only loads when its `opensearchDashboardsVersion` **exactly**
matches the dashboard, and a mismatched plugin stops the whole dashboard
from starting. `install-plugins.sh` therefore:

1. refuses to install a zip built for a different dashboard version, and
2. **removes** an already-installed copy that no longer matches, so the
   dashboard still boots after the upgrade,

and logs a loud warning either way (`/var/log/socblitz-branding.log`
when run by the apt hook). Case data is unaffected — it lives in the
indexer's `wazuh-case-management-*` indices, not in the plugin package.

To bring a plugin back after a Wazuh upgrade: build/download a zip for the
new dashboard version (see the plugin repo), drop it here, remove the old
zip, and run `sudo ./install-plugins.sh`. For the `socblitz*` plugins
(`forensics/`, `socblitz-agents/`, `ueba/`, `patch/`, `soc/`) that is: bump
`opensearchDashboardsVersion` in `<dir>/opensearch_dashboards.json`, run
`<dir>/build.sh` (needs Docker; the first run bootstraps that OSD version,
later runs take a minute), delete the old zip, re-run the installer and
re-stage. Their data lives in indices too (`wazuh-ueba-*`,
`wazuh-socblitz-patch-*`, …), so it survives a plugin removal.

## Branding

The zips are stock upstream builds and say "Wazuh" in places. Two layers
rename that to SocBlitz:

- **Text the browser sees** is renamed by the nginx proxy at serve time
  (same rules as the rest of the dashboard — see
  `branding/nginx/socblitz-dashboard.conf`), and the plugin's own
  colour variables (`--cm-primary` etc.) are re-pointed at the platform
  palette from `branding/assets/socblitz-theme.css`.
- **Text the plugin's server sends out** — notification emails, Slack /
  Teams / webhook payloads, the SMTP `X-Mailer` header, auto-generated case
  descriptions — never passes through nginx, so `install-plugins.sh` patches
  the installed server-side files with the same boundary-safe rules and
  swaps the Wazuh-blue accent in the email/HTML-export templates for blue.
  Every patched JS file is syntax-checked with the dashboard's own Node
  before the dashboard is restarted.

`socblitzAgents` ≥ 1.1.2 and `socblitzPatch` use `socblitzForensics` ≥ 1.1.1 as an *optional*
dependency: the Forensics plugin owns the single Digital Forensics API connection and
exposes it as a server contract that the endpoint-management features in SocBlitz
Agents and the scan/patch features in SocBlitz Patch consume. If Forensics is absent
those features show a clear "not available" notice and the rest of each plugin
still works. Keep them at compatible versions when you rebuild.

## Who can do what

App access comes from OpenSearch Security, Wazuh API RBAC and per-plugin write
gates. `install/create-soc-user.sh <name>` creates an analyst who can edit cases
and use Forensics but only read everything else. Plugin-level write gates (all
default to `["all_access"]`, set in `opensearch_dashboards.yml`):

| Plugin | Setting | Gated actions |
|---|---|---|
| SocBlitz Agents | `socblitz_agents.writeRoles` | deploy, group config, remote shell/files/tasks, scripts and jobs |
| UEBA | `socblitz_ueba.writeRoles` | acknowledging anomalies, watchlist, settings, manual refresh |
| Vulnerability & Patch | `socblitz_patch.writeRoles` | scanning, patching, rebooting, exclusions, jobs, settings |
| Forensics, SOC Overview | — | none: Forensics is fully usable by anyone who can open it; SOC Overview is read-only |

Case management has no gate of its own — its index permissions decide.

Nothing is renamed that code depends on: plugin id `wazuhCaseManagement`,
index names `wazuh-case-management-*`, the `wazuh-alerts-*` pattern, and
the external API path `/api/wazuh-case-management/external/*` are unchanged.
