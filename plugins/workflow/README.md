# SocBlitz Workflows — SOAR-style response playbooks for the Wazuh dashboard

A dashboard plugin (`socblitzWorkflow`) in the **SOC** nav section. It turns an
alert into a handled incident the way MDR providers do: **trigger → enrich →
decide → (approve) → contain → case → notify**, every step recorded on the run,
on the case and as a Wazuh alert.

## What a workflow is

* **Trigger** — rule ids, rule groups, minimum level and an optional Lucene
  query on the alerts index, plus a **throttle** (e.g. one run per attacker IP
  per hour). The engine polls new alerts every 15 s (named queries: one
  indexer request covers every enabled workflow) with a 2-minute overlap and
  per-alert de-duplication, so late-indexed alerts are neither missed nor run twice.
* **Steps** — a tree: If/else and Approval steps branch, every step can use
  the alert and the outputs of earlier steps through `{{…}}` templates
  (`{{alert.data.srcip || alert.data.win.eventdata.ipAddress}}`,
  `{{steps.geo.country}}`, `{{case.case_number}}`, filters `| json | lower | upper | join | first | count`).

| Category | Steps | Talks to |
|---|---|---|
| Enrich | alert history, UEBA risk, endpoint details, IP geolocation, threat intel | alerts index, `wazuh-ueba-latest`, Wazuh API, GeoIP pack alerts, AbuseIPDB / VirusTotal |
| Decide | if/else (14 operators incl. public/private IP), analyst approval (timeout → approve or reject) | — |
| Contain | block IP (firewall-drop / netsh, auto-expiring), disable account, isolate / release host, collect evidence, any active response | Wazuh API `PUT /active-response`, SocBlitz Forensics (Velociraptor) |
| Case | open (with de-duplication key + the alert linked), comment, observables / IOCs, status | Case Management (in-process, or its external API with a key) |
| Notify | Slack, Teams, HTTP webhook, UEBA watchlist, raise Wazuh alert | webhooks, `wazuh-ueba-watchlist`, Wazuh API `POST /events` |
| Flow | wait, set variable, end run | — |

## Safety model

* **Simulate vs live** per workflow. Simulate runs everything except
  containment, which is resolved and validated (agent, OS, command) and
  reported as *"Would block 1.2.3.4 on AppServer2 (firewall-drop3600)"*.
  Templates are created disabled + simulate; going live needs a confirmation
  and raises rule 100410.
* **Protected** IPs/CIDRs (default: private ranges), accounts (root,
  administrator, service accounts) and agents (the manager) are refused in
  every mode.
* **Budgets**: max runs per workflow per hour, max live containment actions
  per hour across all workflows.
* **Kill switch** (Settings): pauses all automation; parked runs stay parked.
* **Tests** (editor › Test) replay the editor's unsaved workflow on a real
  past alert, always simulated, and send no audit alerts.
* Runs interrupted by a dashboard restart mid-step are failed, not replayed.
* Read-only users see everything; editing, approving, running and settings need
  a role in `socblitz_workflow.writeRoles`.

## Templates (MDR scenarios)

| Template | Trigger | Shape |
|---|---|---|
| Phishing email response | 100302-100305 (PhishGuard) | case per mailbox + IOCs → malware/credential/campaign? → page, approve fleet-wide block |
| Brute force → auto-block attacker | 5712, 5763, 100010, 100011, 60204, 100110 | GeoIP + UEBA + history → public IP? → block 1 h on the attacked host, watchlist, case per attacker |
| Brute force succeeded → contain | 100012, 100113, 100650-100652 | P1 case, evidence first, page → approve (auto after 15 min) → block, disable, isolate |
| Impossible travel / risky login | 100610-100620 | UEBA user risk → high/blocked → approve disable; else verification case |
| Malware on endpoint | groups virus, virustotal; 100116, 100119 | P1 case, triage + persistence collection → isolate (auto after 10 min) |
| Password spraying | 100111, 100112, 100631, 100632 | identity-centric: watchlist account, case, identity team |
| UEBA critical-risk entity | 100701, 100705 | risk case with context |
| Patch SLA breach | 100805-100807 | vulnerability case + owner reminder |

## Manager side (`tuning/`)

* `socblitz-workflow-tuning.xml` — rules 100400-100419 for the plugin's
  `{"socblitz_workflow":{…}}` events: run done (3) / failed (7), **containment
  executed (10)**, approval requested (6) / granted (3) / rejected (5) /
  timed out (6), kill switch (8), workflow changed (4) / switched to LIVE (8),
  rate cap (7), workflow-declared incidents (5 / 8 / 11 / 13). Triggers ignore
  these alerts, so workflows can't loop.
* `workflow/install-workflow-ar.sh` — **required for block / disable steps.**
  On 4.x the API only accepts commands listed in `ar.conf`, which a stock
  install doesn't populate. The script adds timed `<active-response>` blocks
  (`firewall-drop`, `netsh`, `host-deny`, `disable-account` × 600/3600/86400 s)
  anchored to rule 100419, which never fires — so nothing triggers
  automatically, but `firewall-drop3600` etc. become valid API commands whose
  undo the agent schedules itself. Permanent actions use `!<script>`.

```bash
sudo tuning/workflow/install-workflow-ar.sh     # applies the tuning pack too, restarts the manager
```

## Configuration (`/etc/wazuh-dashboard/opensearch_dashboards.yml`, keys `socblitz_workflow.*`)

```yaml
socblitz_workflow.scheduler: true          # poll + run on THIS node (one node only)
socblitz_workflow.writeRoles: ["all_access"]
socblitz_workflow.wazuhAppConfigPath: /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
socblitz_workflow.caseServicePath: /usr/share/wazuh-dashboard/plugins/wazuhCaseManagement/server/services/case_service.js
```

All optional; don't add any before the plugin is installed. Everything else
(webhooks, API keys, protected lists, budgets) is in the plugin's Settings tab,
stored in `wazuh-socblitz-workflow-settings`; secrets are never sent back to the browser.

## Data

`wazuh-socblitz-workflow-{workflows,runs,settings}` (kibanaserver writes `wazuh-*`).
A run stores a snapshot of the steps it executes, the triggering alert, every
step's result/output and the approval decisions, so editing a workflow never
changes a run in flight, and runs can pause for days and resume after restarts
(execution is a deterministic replay of recorded results).

## Building

```bash
./build.sh                         # Docker; reuses the OSD 2.19.5 builder image
sudo ../install-plugins.sh
```

Type-check (plugin-helpers doesn't): run `tsc --noEmit` in the builder image
with a tsconfig that includes `common` + `server` (OSD's tsc) or `common` +
`public` (TypeScript ≥ 5).
