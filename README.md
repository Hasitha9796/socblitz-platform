# Wazuh → SocBlitz Dashboard

Non-Docker install of Wazuh 4.14.x on Ubuntu/Debian (indexer + server + dashboard,
untouched, official packages), plus a **SocBlitz rebrand of the dashboard only**
that survives `apt upgrade`.

## Why it's built this way

Rebuilding the Wazuh dashboard itself (it's a large fork of OpenSearch Dashboards)
into a new framework isn't practical or necessary — the sections you rely on
(Threat Hunting, FIM, Vulnerability Detection, MITRE ATT&CK, SCA, reports, etc.)
all live inside that codebase. Instead this package uses Wazuh's **own supported
white-labeling system** to swap every visible brand element for SocBlitz,
on top of a completely stock, upgradable install.

```
socblitz/
├── install/
│   ├── 01-single-node-ubuntu.sh      # all-in-one: indexer+server+dashboard, 1 host
│   ├── 02-distributed-ubuntu.md      # separate hosts, step-by-step
│   ├── configure-alerts-index.sh     # custom alerts index name + shards/replicas, default pattern
│   ├── create-soc-user.sh            # analyst user: edit cases + use forensics, read-only elsewhere
│   └── config.yml.example            # topology file used by the distributed path
├── branding/
│   ├── assets/                       # your SocBlitz art, normalized
│   ├── apply-socblitz-branding.sh
│   ├── install-modern-theme-proxy.sh # nginx: theme CSS + "Wazuh" -> "SocBlitz" rename
│   ├── 99-socblitz-dashboard-branding   # apt hook: re-applies after every upgrade
│   └── README.md                     # what persists automatically vs. what the hook redoes
├── plugins/
│   ├── wazuhCaseManagement-*.zip     # case management plugin, installed by default
│   ├── socblitzForensics-*.zip            # Forensics app (Velociraptor DFIR), installed by default
│   ├── forensics/                    # its source + Dockerized build (./build.sh)
│   ├── socblitzAgents-*.zip               # SocBlitz Agents app (agents, deploy, group config)
│   ├── socblitz-agents/                   # its source + Dockerized build (./build.sh)
│   ├── socblitzUeba-*.zip                 # UEBA app in the Analytics nav section, installed by default
│   ├── ueba/                         # its source + Dockerized build (./build.sh)
│   ├── socblitzPatch-*.zip                # Vulnerability & Patch app (Velociraptor-driven scans/patch jobs)
│   ├── patch/                        # its source + Dockerized build (./build.sh)
│   ├── socblitzSoc-*.zip                  # SOC Overview console, landing page after login
│   ├── soc/                          # its source + Dockerized build (./build.sh)
│   ├── socblitzAnalyst-*.zip              # AI Analyst: Claude-driven Tier-1 triage (ships disabled)
│   ├── analyst/                      # its source + Dockerized build (./build.sh) + unit tests
│   ├── install-plugins.sh            # idempotent, version-safe installer + branding patch
│   └── README.md                     # what to do after a Wazuh upgrade
├── velociraptor/
│   ├── install-velociraptor-server.sh  # server next to the manager + API identity for the dashboard
│   ├── build-agent-bundle.sh           # endpoint clients with this server's config embedded
│   ├── socblitz-client-overrides.yaml       # white-label: SocBlitz service names/paths baked into every client
│   └── README.md
├── agent/
│   ├── build-socblitz-agents.sh           # SocBlitz Agent = white-labelled Wazuh agent + forensics client,
│   ├── socblitz-agent.env                 #   all 17 upstream packages (deb/rpm/msi/pkg/Solaris/AIX/HP-UX)
│   ├── publish-packages.sh           #   serve dist/ + point the dashboard's Deploy tab at it
│   └── README.md                     #   built on Linux; what is/isn't renamed, signing, upgrades
└── tuning/
    ├── socblitz-tuning.xml                # Linux/SSH: slow brute force, success-after-failures, trusted-IP suppression
    ├── socblitz-windows-tuning.xml        # Windows: 27 re-levels, logon classes, 1h correlation, 9 detections
    ├── socblitz-fortigate-tuning.xml      # FortiGate: 8 re-levels, admin/VPN correlation, 20 detections (+ decoders)
    ├── socblitz-geoip-tuning.xml          # country/ASN/impossible-travel rules 100600-100699 (needs geoip/)
    ├── socblitz-ueba-tuning.xml           # UEBA risk/anomaly rules 100700-100719
    ├── socblitz-patch-tuning.xml          # patch job / SLA rules 100800-100819
    ├── socblitz-analyst-tuning.xml        # AI Analyst audit rules 100500-100511
    ├── geoip/                        # custom-geoip integration + install-geoip.sh (run by the installer)
    ├── agent.conf.windows            # Windows agent collection profile (shared group agent.conf)
    ├── lists/                        # CDB lists: socblitz-trusted-ips, geo allowed/blocked countries, anonymizer ASNs
    ├── apply-tuning.sh               # installs + validates + restarts the manager (server nodes)
    ├── test/                         # real-engine suites: Windows (31), GeoIP (30), FortiGate, patch, monitor, UEBA events
    └── README.md                     # noise-vs-signal strategy, tiers, engine quirks, what makes detections rich
```

## SOC Overview (dashboard)

The first thing users see after login is the **SOC → SOC Overview** console
(`plugins/soc`, `/app/socblitz-soc`): a dark, single-screen wall view with alert
rate and severity KPIs, open cases, agent and platform health lights, a
GeoIP attack map with arcs to HQ, a live alert stream, alerts over time, top
attacker IPs and a MITRE ATT&CK coverage matrix — everything drills into
Discover. It follows the browser size (3/2/1 columns) and fills the window.
`install-plugins.sh` makes it the landing page only when the stock
`/app/wz-home` default route is still set. HQ position:
`socblitz_soc.hqLat/hqLon/hqLabel` (default Sydney).

## Detection tuning + GeoIP enrichment (manager)

`tuning/` holds the rule packs the installer loads with `apply-tuning.sh`
(validated with `wazuh-analysisd -t` before the manager restarts, rolled back
if rejected): Linux/SSH correlation and trusted-IP suppression, Windows
re-levels and logon correlation, FortiGate decoders and detections, fleet
monitoring, AI Analyst audit (100500-100511), GeoIP (100600-100699), UEBA (100700-100719) and patch
(100800-100819). See `tuning/README.md`.

Stock Wazuh 4.x geolocates IPs only in the indexer, after the rules have run.
`tuning/geoip/` moves that to the manager: an integratord script looks up the
alert's public IP in GeoLite2 City/ASN, keeps a per-account login baseline,
and re-injects the result, so rules can fire on *successful login from a
blocked country*, *first login of this account from a new country/ASN*,
*hosting/VPN provider*, or *impossible travel*. Allowed/blocked countries are
the CDB lists in `tuning/lists/`. The single-node installer runs
`install-geoip.sh` for you; re-run it after a `wazuh-manager` upgrade (the
package may drop the `maxminddb` python module). Details in
`tuning/geoip/README.md`.

## UEBA (dashboard)

**Analytics → UEBA** (`plugins/ueba`) scores every user, host and external
source IP 0-100 from the alerts already in the indexer, every 15 minutes over
a 7-day window, and flags behaviour new for that entity against a 30-day
baseline: new host or user pairing, new country, unusual hour, volume spike,
first-seen rule, and the GeoIP pack's flags. Anomalies and risk-band
escalations are forwarded to the manager as Wazuh alerts (rules
100700-100719; watchlisted entities always at level 12), and analysts can
acknowledge anomalies and keep a watchlist. It works without GeoIP but is much
sharper with it. See `plugins/ueba/README.md` for the scoring formula.

## AI Analyst (dashboard)

**SOC → AI Analyst** (`plugins/analyst`) is an autonomous Tier-1 analyst:
it groups new alerts (level >= 7 by default) into incidents per rule + agent +
source IP / user, investigates each with Claude (Anthropic API) using
read-only tools (alert search, agent baseline, UEBA, GeoIP, threat intel,
past decisions), closes false positives at high confidence, and opens or
reuses a Case Management case for true positives, emailing the affected
client through Case Management's SMTP relay. Shadow vs active mode, a
never-auto-close level, hourly and daily budgets, and audit alerts
100500-100511 (`tuning/socblitz-analyst-tuning.xml`). It ships disabled: set
an Anthropic API key, map clients and configure SMTP first. See
`plugins/analyst/README.md`.

## Vulnerability & Patch (dashboard)

**SocBlitz Vulnerability** (`plugins/patch`) joins the CVEs the Wazuh
vulnerability detector already reports with the updates each endpoint can
actually install (apt/dnf/zypper/apk, Windows Update, macOS), collected over
the SocBlitz Forensics client — so the question becomes *which patch removes the
most critical exposure*. On top of that: patch jobs with schedules and reboot
policies, per-host compliance scores, patch SLAs by severity, and Wazuh
alerts for failed patch runs, overdue reboots, SLA breaches and compliance
changes (rules 100800-100819). Scanning and
patching need the Forensics plugin and Velociraptor server; without them only
the CVE side works. See `plugins/patch/README.md`.

## Forensics (Velociraptor)

The dashboard gets a **SocBlitz Forensics → Forensics** app (`plugins/forensics`)
backed by a [Velociraptor](https://docs.velociraptor.app/) server: live
artifact collection from any endpoint, fleet-wide hunts, one-click network
quarantine, and an Endpoints view that joins every Wazuh agent with its
Velociraptor client so coverage gaps are obvious. The single-node installer
offers to set the server up; `velociraptor/build-agent-bundle.sh` then
produces the client binaries (config embedded, SocBlitz service names) that
`agent/build-socblitz-agents.sh` folds into the **SocBlitz Agent** packages.

## SocBlitz Agents (dashboard)

The stock "Agents management" menu is hidden and replaced by a **SocBlitz Agents**
app (`plugins/socblitz-agents`): the enrolled endpoint list, a deploy wizard that
hands you the exact install command for the right **SocBlitz Agent** package for
that platform (with a working download link), and agent group configuration —
create and delete groups, edit and push a group's `agent.conf`, and move
agents between groups. `agent/publish-packages.sh` wires the wizard to the
packages built below.

Since 1.1.0 it is also a lightweight **RMM console** — NetLock-RMM-style
endpoint management built on the SocBlitz Forensics (Velociraptor) client that
already ships inside every SocBlitz Agent package. Open any endpoint for a file
browser (download/upload), a live task manager and service manager
(start/stop/restart), and Wazuh syscollector inventory (software, ports,
interfaces). Fleet-wide it adds a **script library** (PowerShell/Bash/Python)
with on-demand and scheduled runs against agents, groups or everything, and
**resource monitoring** (CPU/memory/disk/uptime) whose threshold breaches are
forwarded to the manager as real Wazuh alerts (rules in
`tuning/socblitz-monitor-tuning.xml`). It needs the `socblitzForensics` plugin (an
optional dependency); without it those pages show a clear notice and the rest
still works.

## SocBlitz Agent (endpoints)

`agent/` rebuilds every official Wazuh agent package — Debian/Ubuntu, RHEL
family, Windows, macOS, Solaris 10/11, AIX and HP-UX — as *SocBlitz Agent*, with
the SocBlitz Forensics client inside the same package on the platforms
Velociraptor supports (Linux x86_64/arm64, Windows, macOS). Everything is
done on this Linux host with stock tooling; the agent itself is byte-for-byte
upstream, so it enrols, reports and upgrades exactly like a Wazuh agent. See
`agent/README.md` for the build, install commands, signing and the precise
list of what is and isn't renamed.

## Quick start (single node)

```bash
scp -r socblitz/ user@your-server:/tmp/
ssh user@your-server
sudo bash /tmp/socblitz/install/01-single-node-ubuntu.sh
```

That, in order:

1. installs stock Wazuh 4.14.x with the official assisted installer;
2. asks for the **alerts index name, primary shard count and replica count**
   (alerts then land in `<name>-alerts-4.x-YYYY.MM.dd` instead of
   `wazuh-alerts-4.x-…`, and `<name>-alerts-*` becomes the dashboard's
   default index pattern);
3. installs the detection tuning and the GeoIP enrichment on the manager
   (`tuning/geoip/install-geoip.sh`, falling back to plain
   `tuning/apply-tuning.sh` if GeoIP can't be set up);
4. applies SocBlitz branding and installs every bundled plugin (case
   management, Forensics, SocBlitz Agents, UEBA, Vulnerability & Patch, SOC
   Overview), with the SOC Overview as the landing page, and installs the apt
   hook so future `apt upgrade` runs re-apply all of it without you doing
   anything;
5. offers the modern-theme nginx proxy and the Velociraptor server for
   Forensics / Patch.

The index step is its own script, `install/configure-alerts-index.sh`, so it
can be run on its own (or unattended with `INDEX_PREFIX`, `INDEX_SHARDS`,
`INDEX_REPLICAS` and `INDEXER_PASSWORD` set). It edits Filebeat's `wazuh`
module prefix and index template, pushes the template to the indexer, sets
the Wazuh app's `pattern`, and creates/defaults the index pattern — all of
which live in config files that package upgrades preserve, so it is a
one-time step. Alerts already indexed under the stock name are left where
they are.

## Quick start (distributed)

Follow `install/02-distributed-ubuntu.md` — you'll run the official installer
in indexer/server/dashboard roles across separate hosts, then copy this whole
folder to the server and dashboard hosts. The indexer stays 100% stock; the
server node(s) get the tuning + GeoIP (every node of a server cluster), the
dashboard host(s) get the branding and plugins. A few steps need the indexer
admin certificate and so run on an indexer node — the doc calls them out.

## Users and access

`sudo install/create-soc-user.sh <name>` creates a SOC analyst who can edit
cases and use Forensics but only read everything else. Permissions span three
layers — OpenSearch Security, Wazuh API RBAC (the dashboard runs as the
logged-in user) and per-plugin write roles (`socblitz_agents/socblitz_ueba/socblitz_patch.writeRoles`,
default `all_access`) — and the script sets all three. See
`plugins/README.md` → "Who can do what".

## Upgrading Wazuh

- **Dashboard:** the apt hook re-applies branding and re-installs the
  plugins from the staged copy in `/opt/socblitz/`. A plugin built for a
  different dashboard version is removed rather than left to block startup;
  rebuild it (`plugins/README.md`). After building any new plugin zip,
  re-run `branding/apply-socblitz-branding.sh` from the repo so the
  staged copy is current.
- **Manager:** rules, lists and the GeoIP config live under `/var/ossec/etc`
  and survive; re-run `tuning/geoip/install-geoip.sh` in case the package
  replaced the framework python.

## What "SocBlitz" branding covers

| Element | Where it shows | Mechanism | Survives `apt upgrade`? |
|---|---|---|---|
| App title / browser tab text | Every page | `opensearch_dashboards.yml` | Yes (config file) |
| Favicon | Browser tab | `opensearch_dashboards.yml` + file | Yes (config) / re-applied by hook (file) |
| Header mark (small icon) | Top nav bar | `opensearch_dashboards.yml` | Yes (config file) |
| Full wordmark logo | Top nav bar, main menu | `opensearch_dashboards.yml` + Wazuh advanced setting | Yes (config + saved object) |
| Loading / splash logo | App boot, health check | `opensearch_dashboards.yml` + Wazuh advanced setting | Yes (config + saved object) |
| PDF report header text | Generated PDF reports | Wazuh advanced setting (`customization.reports.header`) | Yes (stored in the indexer) |
| Login screen background art | Login page | Best-effort static file replace | Re-applied by hook — see caveat in `branding/README.md` |
| Modern dark/blue theme (rounded panels, buttons, tables, nav) | Every page | nginx `sub_filter` injects `socblitz-theme.css` | **Yes, automatically — nginx never touches a Wazuh file** |

Run `branding/install-modern-theme-proxy.sh` after the branding script to add
the modern theme. It puts nginx in front of the dashboard (moving the
dashboard itself to loopback-only) and injects the stylesheet into every
page as it passes through — see `branding/nginx/socblitz-dashboard.conf`
for exactly how, and why this approach beats patching Wazuh's own files.

See `branding/README.md` for the full explanation of *why* each row does or
doesn't need the hook.
