# socblitzAgents — the "SocBlitz Agents" dashboard app

Replaces the stock **Agents management** nav category (hidden by
`branding/apply-socblitz-branding.sh`, step 7c) with a single SocBlitz-owned
place for everything to do with agents — enrolment, deployment, group
configuration, and **RMM-style endpoint management**: remote shell (via
scripts), a file browser, a live task and service manager, software/hardware
inventory, resource monitoring with Wazuh alerts, and a script library with
scheduled jobs.

## Tabs

* **Agents** — every enrolled endpoint with status, OS, version and groups;
  restart or remove a selection. Click a name to open the endpoint.
* **Deploy new agent** — pick the platform, manager address, group, agent
  name and registration password, and get the exact install command for the
  matching **SocBlitz Agent** package with a working download URL.
* **Group configuration** — create/delete groups, edit and push a group's
  `agent.conf`, and move agents between groups.
* **Scripts** — a library of commands/scripts (PowerShell, Bash, sh, zsh,
  Python; per-OS). Run one on demand against agents, groups or the whole
  fleet, with live output and exit codes; every run is recorded. The library
  is seeded with a handful of starter scripts (system snapshot, service
  status/restart, disk usage; per-OS) so "Run now" works out of the box; they
  are ordinary scripts you can edit or delete, and your changes survive
  upgrades (see `server/services/script_templates.ts`).
* **Scheduled jobs** — run a script on a schedule (interval, 5-field cron, or
  once) against a target set. A per-node scheduler starts due jobs and keeps
  a run history.
* **Monitoring** — turn on fleet resource sampling (CPU / memory / disk /
  uptime), see the fleet at a glance, set thresholds, and review breach
  events. Breaches are forwarded to the Wazuh manager as real alerts.

### Per-endpoint (open an agent from the Agents tab)

* **Overview** — agent + inventory facts and the latest resource sample.
* **Inventory** — Wazuh syscollector: software, hotfixes, ports, processes,
  interfaces, addresses (what the agent last reported).
* **Remote shell** — points at Scripts → "Run now" for this endpoint (an
  interactive terminal is intentionally not shipped in this version).
* **Files** — browse the filesystem, download a file, upload a file.
* **Processes** — live process list with terminate.
* **Services** — live service list with start / stop / restart.
* **Monitoring** — this endpoint's CPU / memory / disk history as charts.

## How it talks to things

Three back ends, each with the credentials it should have and nothing more:

1. **Wazuh manager API, in the browser**, through the wazuh plugin's own
   `/api/request` proxy (agents, groups, `agent.conf`, syscollector
   inventory) — same path the stock UI uses, under the logged-in user's RBAC.
2. **Digital Forensics**, server-side, through the **socblitzForensics** plugin. That
   plugin owns the single gRPC/mTLS API connection this dashboard has; it is
   an *optional* dependency here, exposed as a server setup contract
   (`plugins/forensics/server/types.ts`). Everything endpoint-level — remote
   shell, files, processes, services, script runs and the monitoring
   samples — is a `SocBlitz.*` artifact (see `server/artifacts/`) collected on one
   client over that connection. User input travels as artifact parameters
   (argv / env / file contents), never spliced into a command line. If
   socblitzForensics is not installed, those features degrade to a clear "not
   available" message and the rest of the app keeps working.
3. **Wazuh manager API, server-side**, for the two pieces that run without a
   browser session — the job scheduler (resolving job targets to agents) and
   the monitor→Wazuh forwarder. Credentials are the dashboard's own: the
   `hosts:` entry in the wazuh plugin's `wazuh.yml`, readable only by the
   dashboard service user.

## Where its data lives

Scripts, jobs, run history, monitor settings and monitor events are stored in
the indexer under **`wazuh-socblitz-agents-*`** indices. That prefix is deliberate:
the stock Wazuh security config grants the dashboard's internal user
(`kibanaserver`, role `manage_wazuh_index`) full access to `wazuh-*` and
nothing else, so the scheduler — which has no user session — can read and
write without any change to the security configuration.

## Server-side endpoint operations (Digital Forensics artifacts)

`server/artifacts/*.yaml` are registered on the Digital Forensics server at plugin
start (and re-registered on demand); an upgraded plugin ships its own
versions. They are cross-platform (Windows / Linux / macOS) and were verified
against Digital Forensics 0.77:

| Artifact | Used by |
|---|---|
| `SocBlitz.Remote.Exec` | Script runs, "run now", scheduled jobs |
| `SocBlitz.Remote.Ls` / `SocBlitz.Remote.Fetch` / `SocBlitz.Remote.Put` | Files tab |
| `SocBlitz.Remote.Pslist` / `SocBlitz.Remote.Kill` | Processes tab |
| `SocBlitz.Remote.Services` / `SocBlitz.Remote.ServiceControl` | Services tab |
| `SocBlitz.Monitor.Stats` | Monitoring (a `CLIENT_EVENT` artifact on every endpoint) |

## Monitoring → Wazuh alerts

With forwarding on, each threshold breach/recovery is sent to the manager via
`POST /events` as `{"socblitz": {...}}`; the stock `json` decoder turns it into
`socblitz.*` fields and the rules in **`tuning/socblitz-monitor-tuning.xml`** (ids
100900–100910) raise the alert:

* 100901 CPU breach (level 7), 100902 memory breach (7), 100903 disk breach
  (10), 100910 recovery (3).

Install those rules with `tuning/apply-tuning.sh` (it validates the ruleset
with `wazuh-analysisd -t` and rolls back on error).

## Configuration (`/etc/wazuh-dashboard/opensearch_dashboards.yml`)

OSD derives the config path from `snake_case(id)`, so keys are **`socblitz_agents.*`**:

```yaml
socblitz_agents.packagesPath: /var/www/socblitz-agents            # deploy wizard packages
socblitz_agents.downloadBase: https://siem.example.com/socblitz-agents
socblitz_agents.managerAddress: 10.0.0.5
socblitz_agents.wazuhAppConfigPath: /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
socblitz_agents.scheduler: true          # run jobs + monitor eval on THIS node (one node only)
socblitz_agents.schedulerIntervalSeconds: 30
socblitz_agents.remoteWaitSeconds: 90    # how long a live "collect and wait" op blocks
socblitz_agents.writeRoles: ["all_access"]   # security-plugin roles allowed to CHANGE things
```

`writeRoles` is the plugin's authorisation: everything here acts on
endpoints with the plugin's own credentials, so the security plugin's index
permissions never see it. Callers whose security roles (or backend roles, as
`/_plugins/_security/authinfo` reports them) include none of `writeRoles`
get the app read-only — every POST/PUT/DELETE (remote shell, file upload,
kill, service control, scripts, jobs, monitor settings) returns 403 with a
clear message, GET is untouched, and the denial is logged with the user
name. `["*"]` disables the check; without the security plugin everyone
writes. See `install/create-soc-user.sh` for a read-only analyst user.

All keys are optional; `agent/publish-packages.sh` writes the first three.
Don't add any key before the plugin is installed — OSD refuses to start on
config keys it doesn't know.

## Building

```bash
./build.sh                  # Docker; -> ../socblitzAgents-2.19.5-<version>.zip
sudo ../install-plugins.sh
```

Requires **socblitzForensics ≥ 1.1.1** for the endpoint-management features (it
exposes the Digital Forensics contract this plugin consumes). Both build the same
way; install order doesn't matter.
