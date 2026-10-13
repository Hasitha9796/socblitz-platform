# SocBlitz UEBA — user & entity behaviour analytics for the Wazuh dashboard

A dashboard plugin (`socblitzUeba`) that appears in the **Analytics** section of
the left navigation, next to Discover and Dashboards. It reads the alerts the
manager already produces and answers the questions those alerts don't: *which
accounts, hosts and external addresses are risky right now, and what is each
of them doing that it never did before?*

## What it computes

**Entities.** Users (from `data.dstuser`, `data.srcuser`,
`win.eventdata.targetUserName/subjectUserName`, AWS/Office 365/Okta user
fields…), hosts (`agent.name`) and public source IPs (`data.srcip`). Names are
normalised (`DOMAIN\Alice`, `alice@corp.local` and `Alice` are one user);
machine accounts, DWM/UMFD sessions, SIDs and a configurable ignore list are
dropped.

**Risk score (0–100)**, per entity, recomputed every 15 minutes over a 7-day
window:

```
mass  = Σ_level  level²/10 · log2(1 + n_level) · 0.5^(age / half-life)   (half-life 3 d)
score = 100 · (1 − e^(−(mass + bonus) / k))                              (k = 60)
```

The logarithm keeps volume from swamping severity: 1 000 level-3 alerts
weigh 9, one level-13 alert 17, twenty of them 74 — so a brute-forced
service account and a single successful login from a blocked country end up
where an analyst would put them.

`bonus` is explicit, explainable context and is stored with the score:
attack diversity (distinct MITRE tactics), verdicts of the GeoIP pack
(brute force that succeeded, impossible travel, blocked/non-allowed country,
VPN/hosting network, new country for the account), many failed logins
followed by a success, open behaviour anomalies, being on the watchlist.
Bands: critical ≥ 80, high ≥ 60, medium ≥ 35, low ≥ 15 (all configurable).

**Behaviour anomalies** — the last 24 h against the entity's own 30-day baseline:

| Kind | Severity | Source |
|---|---|---|
| impossible_travel, privileged_abroad, blocked_country | high | GeoIP pack rules 100620 / 100612 / 100611 |
| new_country, new_country_org, anonymizer | medium | GeoIP pack rules 100615 / 100617 / 100613-4 |
| new_asn | low | GeoIP pack rule 100616 |
| new_host_for_user | medium | successful logins: user ↔ host pairs never seen (account with ≥ 5 baseline logins) |
| new_user_on_host | low | a host ≥ 2 accounts use gets one it never had |
| unusual_hour | low / medium | logins in hours of day the account used < 2 % of the time; one per account and day (≥ 30 baseline logins over ≥ 5 days; needs Painless scripts) |
| volume_spike | low / medium | alerts in 24 h > mean + 3σ (6σ) of the baseline's daily counts, and > 20 |
| new_rule_for_entity | low / medium / high by level | a level ≥ 7 rule never seen for this entity in the baseline |

Anomalies have deterministic ids (entity + kind + day + evidence), so a
refresh never duplicates one and an analyst's acknowledgement sticks.

**Wazuh alerts.** Risk-band escalations into configured bands and anomalies
of configured severities are forwarded to the manager as
`{"socblitz_ueba": {...}}` events through the API (`POST /events`, the same
channel SocBlitz Agents monitoring uses); `tuning/socblitz-ueba-tuning.xml` (100700–100719)
turns them into alerts — watchlisted entities always at level 12.

## Pages

* **Overview** — band counts, anomalies by kind, entities per band over time,
  riskiest users / hosts / IPs, open anomalies, watchlist hits, engine status
  and a *Refresh now* button (writers only).
* **Entities** — every scored entity, filter by type / band / watchlist, search
  by name or related entity.
* **Entity** — the score explained line by line, risk over time, alerts per
  day and per hour, anomalies (acknowledge / reopen), contributing alerts
  (highest level first) with links to the related hosts / users / IPs, *Open in
  Discover*, *Case management*, *Watch*.
* **Anomalies** — all of them, filter by status / kind / severity / entity / period.
* **Watchlist** — pin accounts, hosts or addresses with a note.
* **Settings** — scoring window, half-life, `k`, band thresholds, baseline
  length, refresh interval, privileged-account regex, ignored users, what is
  forwarded to the manager.

Read-only users (see `install/create-soc-user.sh`) see everything; acknowledging,
watchlist, settings and manual refresh need a role in `socblitz_ueba.writeRoles`.

## Where its data lives

| Index | Content |
|---|---|
| `wazuh-ueba-latest` | one document per entity, replaced on every refresh |
| `wazuh-ueba-snapshots` | one document per entity per refresh (score trend), pruned after `baseline_days` |
| `wazuh-ueba-anomalies` | anomalies with status / acknowledgement |
| `wazuh-ueba-watchlist`, `wazuh-ueba-settings` | as named |

The `wazuh-*` prefix is what lets the dashboard's internal user write them
(stock role `manage_wazuh_index`); no security-config changes are needed.

## Configuration (`/etc/wazuh-dashboard/opensearch_dashboards.yml`, keys `socblitz_ueba.*`)

```yaml
socblitz_ueba.alertsPattern: ""        # default: the `pattern:` of the wazuh plugin's wazuh.yml (socblitz-alerts-*)
socblitz_ueba.wazuhAppConfigPath: /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
socblitz_ueba.scheduler: true          # run the engine in THIS dashboard node (one node only)
socblitz_ueba.maxEntities: 1000        # most active entities kept per type and refresh
socblitz_ueba.writeRoles: ["all_access"]
```

All keys are optional. Don't add any of them before the plugin is installed —
OSD refuses to start on config keys it doesn't know.

## Cost

Each refresh runs ~12 aggregation queries over the scoring window (one per
entity field) plus the anomaly queries over the baseline; on this box
(~900 k alerts/day during a brute force, 7-day window) a refresh takes a few
seconds. Nothing is computed on page load except the entity page's own
alert query, which is filtered to one entity.

## Building

```bash
./build.sh          # Docker; reuses the OSD 2.19.5 builder image socblitz-agents created
# -> ../socblitzUeba-2.19.5-1.0.0.zip ; then: sudo ../install-plugins.sh
sudo ../../tuning/apply-tuning.sh     # installs socblitz-ueba-tuning.xml on the manager
```
