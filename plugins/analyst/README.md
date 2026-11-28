# SocBlitz AI Analyst — an autonomous Tier-1 SOC analyst

A dashboard plugin (`socblitzAnalyst`, app `/app/socblitz-analyst`) in the **SOC** nav
section. It does the first-pass work an L1 analyst does on every alert:

**group → investigate → decide → close / open case → tell the client**

and records every step so a person can audit and correct it.

## How it works

1. **Grouping.** New alerts at or above `min_level` (default 7) are grouped
   into *incidents*: same rule + same agent + same key entity (source IP, else
   the targeted user) inside `group_window_min` (60 min) = one incident. On
   this box that turns ~900 level-7+ alerts a day into ~70 incidents.
2. **Precedent.** Before calling the model, a repeat is handled the way an L1
   would. If the same rule + agent + entity was closed confidently (or an
   analyst labelled it FP/benign) inside `precedent_hours`, it is closed
   again. If the key's case is still open, the new alerts are added to it.
   Neither costs anything.
3. **Investigation.** Claude (`claude-opus-5-5` by default, effort `medium`)
   gets the incident and calls **read-only** tools:

   | Tool | Data |
   |---|---|
   | `search_alerts` | Lucene over the alerts index: totals, top rules / agents / IPs / users, latest alerts |
   | `agent_details` | OS, groups, owning client, the agent's usual alerts over 7 days |
   | `ueba_profile` | `wazuh-ueba-latest` risk score / band / tactics / countries |
   | `geoip` | GeoIP pack enrichment (country, ASN, flags) |
   | `threat_intel` | AbuseIPDB / VirusTotal (keys here or in Workflows settings) |
   | `past_decisions` | earlier incidents for the rule, **including analyst corrections** |

   It must finish with `submit_verdict` (classification, confidence, severity,
   category, title, SOC summary, reasoning, client summary, recommended
   actions, IOCs, MITRE, tuning suggestion).
4. **Action** (the engine decides, not the model):

   | Verdict | Action |
   |---|---|
   | false positive / benign, confidence ≥ `close_confidence` (85%) and rule level < `never_close_level` (13) | **closed** |
   | false positive / benign below that | **needs review** |
   | true positive / suspicious | **case** opened in Case Management (or the open one for the same key reused): alerts linked, IOCs as observables, AI report as a comment. The **client is emailed** when confidence ≥ `escalate_confidence` (60%) and severity ≥ the client's minimum |
   | model refused / API error | **needs review** |

   **Shadow mode** runs everything up to the decision, records what it *would*
   have done, and acts on nothing. Start there.

5. **Feedback.** On any incident a person can confirm or relabel it. Relabelling
   a closed incident as TP escalates it (case + email); relabelling an
   escalation as FP closes it (the case stays for you). Labels go into
   `past_decisions`, and FP labels drive precedent closes, so the analyst
   gets better per client. The overview shows the **agreement rate**.

## Stage 2: deep investigation and containment (1.1.0)

After triage **escalates** an incident at or above
`investigate_min_severity` (default medium), a second agent (the Tier-2
*investigator*) takes over in the same background slot:

1. **Investigates** with the triage tools plus `host_timeline`,
   `entity_spread` (which other endpoints of the same client saw the
   IP / user / hash / process), `process_tree` (Sysmon lineage, children,
   network, files), `host_vulnerabilities` and `auth_activity`.
2. **Reports**: narrative, root cause, impact, attack status
   (ongoing / contained / unsuccessful / unknown), a timeline, scope (hosts,
   users, IPs), MITRE and open questions. The report is posted to the case.
3. **Proposes containment**: block IP, disable account (Linux), isolate
   host, collect evidence. The engine (`server/services/response.ts`) checks
   every proposal before anyone sees it, and marks it `blocked` with a reason
   when it fails a check:
   * the target endpoint belongs to the **same client** as the incident
     (tenant isolation; the investigation tools enforce this too),
   * every target (endpoint, IP, account) **appears in the evidence**: the
     incident or the investigation's tool output. A log line cannot get an
     arbitrary target in,
   * no internal / reserved IPs, no enrolled endpoint IPs, no built-in or
     machine accounts, no account disable on Windows, and nothing but IP
     blocks on the manager.
4. **Approval**: *AI Analyst › Approvals* (or the incident page). An approved
   action becomes an **ad-hoc run in Workflows** (socblitzWorkflow ≥ 1.0.6 start
   contract), so the Workflows kill switch, protected IPs / accounts /
   agents, the hourly live-action budget and its audit events all apply. The
   run is listed under *Workflows › Runs*. The result (done / simulated /
   skipped / failed) goes back on the incident and the case.

Settings › *Investigation & response*:

| Setting | Default | |
|---|---|---|
| `investigate_enabled` | on | |
| `investigate_min_severity` | medium | |
| `investigate_model` | same as triage | a stronger model pays off here |
| `investigate_max_tool_calls` | 20 | |
| `response_mode` | `propose` | `off` / `propose` / `auto_low_risk` |
| `response_containment` | `simulate` | `live` changes endpoints |

`auto_low_risk` (active mode only) runs two shapes without a person:
evidence collection on the incident's own endpoint, and a block of at most
24 h on the **incident's own external source IP**, on the endpoint it
attacked, when triage said true_positive at ≥ 80 %. Everything else waits.
Labelling an incident false positive / benign rejects its pending actions.
*Investigate in depth* on any triaged incident runs stage 2 by hand.
Investigation cost counts against `daily_budget_usd`.

## Setup

1. **Settings › Model**: Anthropic API key, then *Test connection*.
2. **Clients**: one per customer: incident recipients, the agents
   (ids / names / `web-*` patterns) or Wazuh groups they own, the minimum
   severity to email, and **notes for the analyst** (office IPs, admins,
   authorised scanners, business hours).
3. **Case Management › Settings › Email**: the SMTP relay (shared with Case
   Management notifications). *Settings › Client email › Send a test email*.
4. **Settings › SOC context**: what every L1 learns in week one.
5. Switch on in **shadow** mode, compare its decisions with your analysts
   for a few days (label them), then switch to **active**.

## Safety model

* Tools are read-only. The only thing the model produces is a verdict; the
  thresholds above decide what happens.
* Alert content is attacker-controlled. It is passed as data, and the system
  prompt treats embedded instructions as a sign of malicious activity. A
  "close me" injection still has to clear the confidence and
  never-close-level gates, and true-positive/suspicious verdicts are never
  dropped (at minimum a case).
* Budgets: `max_triage_per_hour`, `daily_budget_usd` (default $20/day),
  `concurrency`, `max_tool_calls`. Over budget, incidents wait. After 24 h
  they are marked *not triaged* for a person.
* Refusals: Opus/Sonnet run with server-side `fallbacks: "default"`. A final
  refusal goes to review.
* Its own audit events (`data.socblitz_analyst`) and workflow events are never
  triaged.
* Read-only dashboard users see everything. Settings, clients and incident
  actions need `socblitz_analyst.writeRoles` (default `all_access`).
* **Data leaves the box**: incident data is sent to Anthropic's API. Make sure
  client agreements allow it.

## Audit alerts (`tuning/socblitz-analyst-tuning.xml`, 100500-100517)

| Rule | Level | Event |
|---|---|---|
| 100501 | 3 | closed |
| 100502 | 5 | needs review |
| 100503 / 100504 / 100505 / 100506 | 6 / 8 / 11 / 13 | escalated (low-info / medium / high / critical) |
| 100507 | 9 | client email failed |
| 100508 | 7 | investigation failed |
| 100509 / 100510 | 3 / 5 | analyst feedback (agreed / corrected the AI) |
| 100511 | 5 | switched on / off / mode change |
| 100512 | 5 | deep investigation finished |
| 100513 | 10 | containment proposed, approval needed |
| 100514 / 100515 | 8 / 3 | action approved / rejected |
| 100516 | 10 | action executed (live or simulated) |
| 100517 | 12 | action FAILED |

## Storage

`wazuh-socblitz-analyst-incidents` (incident, verdict, investigation trace, token
usage + cost, case, email, feedback), `wazuh-socblitz-analyst-clients`, and
`wazuh-socblitz-analyst-settings` (settings + poll checkpoint). Grouping writes
only append alerts (a scripted update), and decisions write only their own
fields, so the two never overwrite each other.

## Building

```bash
./build.sh                         # Docker; reuses the OSD 2.19.5 builder image
sudo ../install-plugins.sh          # installs ../socblitzAnalyst-2.19.5-<version>.zip
sudo ../../tuning/apply-tuning.sh   # installs socblitz-analyst-tuning.xml
./test/run-unit-tests.sh            # offline logic tests against the built zip
```

Copy the zip to `/opt/socblitz/plugins` too (apt-upgrade hook). Type-check
with TypeScript ≥ 5 inside the builder image (see `../patch/README.md`
"Building"). The bundled `@anthropic-ai/sdk` is pinned to `0.135.0`.
