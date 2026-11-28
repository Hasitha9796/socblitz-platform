# Detection tuning — less noise, richer alerts

Wazuh out of the box behaves like a log-level rule engine: every rule at or
above level 3 becomes an "alert", one per event. Sentinel, Splunk ES and the
like show you *incidents*: one correlated, enriched object per attacker or
per host, with the raw events underneath. The gap is not the data — Wazuh
already stamps GeoIP, MITRE ATT&CK and compliance tags on every alert — it is
the correlation layer and the triage tiers, both of which are ours to build.

## What this install's first day actually looked like

504 alerts, one host (the manager itself, no agents yet):

| Share | What | Verdict |
|---|---|---|
| 37% | `5710` "sshd: invalid user" L5 — 184 atoms from 8 internet IPs | Real attack, wrong shape: one attacker made 68 attempts in an hour, max 4 per 2 min. Stock brute-force rule 5712 needs 8 in **120 s** → never fired. **184 low alerts, 0 high ones.** |
| 56% | `19007/8/9` SCA (CIS benchmark) L3–7 | One-time flood: SCA alerts on the first scan and then **only when a check's result changes**. Not recurring noise — leave it. |
| 7% | PAM sessions, dpkg, sudo, new user L3–8 | Audit trail. Correct at level 3–7; belongs in the data, not on a triage screen. |

So the fix is not "raise the log threshold" — that throws away the raw
material hunting and correlation need — it is (1) correlate, (2) tier, (3)
suppress known-good, (4) add the telemetry that makes rules rich.

## 1. Correlation — this pack (`socblitz-tuning.xml`)

| Rule | Fires when | Level |
|---|---|---|
| 100010 | 10 × invalid-user failures from one IP within **1 h** | 10 |
| 100011 | 10 × wrong-password failures (existing user) from one IP within 1 h | 10 |
| 100012 | a **successful** login from an IP that already produced a brute-force alert within 1 h | **12** |
| 100013 | SSH failure from an IP in `lists/socblitz-trusted-ips` → level 2 (never indexed, never counted) | 2 |

Verified on the live engine: a scripted slow attacker (18 attempts, 20 s
apart) produced one 100010 at the 10th attempt with 5712 silent, and a
subsequent key login from that IP produced one 100012.

```bash
sudo ./apply-tuning.sh          # on every Wazuh server node; validates, then restarts the manager
```

**The gotcha that cost an afternoon** (and explains why stock rule 40111
"Multiple authentication failures" never fires for SSH): analysisd puts an
event into *either* the `if_matched_sid` list *or* the `if_matched_group`
lists, never both (`src/analysisd/analysisd.c`, the `else if` after the
`sid_prev_matched` block). Since 5712/5763 watch 5710/5760 by sid, sshd
failures never enter the `authentication_failed` group list. **Write
correlation rules against the SID, not the group,** unless nothing else
watches that SID. Also: `wazuh-logtest` does not replay frequency windows
faithfully — test correlation against the running manager (real failed
logins at the host's non-loopback IP, then read `alerts.json`).

### The workflow for everything else

Every week, pull the top rules and put each one in a bucket:

```bash
curl -sk -u admin:PASS "https://127.0.0.1:9200/socblitz-alerts-*/_search?size=0" \
  -H 'content-type: application/json' -d '{"query":{"range":{"timestamp":{"gte":"now-7d"}}},
  "aggs":{"r":{"terms":{"field":"rule.id","size":30},"aggs":{"d":{"top_hits":{"size":1,
  "_source":["rule.description","rule.level","rule.groups"]}}}}}}'
```

| Bucket | Action | How |
|---|---|---|
| Atom of a pattern | keep the atom low, add a `frequency`/`timeframe` rule at 10+ | like 100010 — `if_matched_sid`, `same_srcip` / `same_dstuser` / `different_srcuser` |
| Known-good source | suppress | child rule with `<list>` lookup → level 2 (100013), or `<srcip>` / `<hostname>` |
| Audit trail | keep, but out of the triage view | leave at 3–7; see tiers below |
| Genuinely useless here | demote or exclude | `<rule id="X" overwrite="yes" level="2">` in `socblitz-tuning.xml`, or `<rule_exclude>` in ossec.conf |
| Too coarse | sharpen with fields | add `<field name="data.win.eventdata.…">`, `<match>`, `<regex>` conditions |

## 2. Tiers — treat levels as severity classes, not one queue

| Level | Meaning | Where it goes |
|---|---|---|
| 0–2 | processed for correlation, **not indexed** | nowhere (`log_alert_level` is 3) |
| 3–6 | telemetry / audit trail | indexed; Discover, hunting, reports |
| 7–9 | worth a look | dashboards, saved searches |
| 10–11 | incident-grade, correlated | SOC queue: `rule.level >= 10`; open a case (Case Management plugin) |
| 12–15 | act now | email / integrations (`email_alert_level`, Slack, PagerDuty, active response) |

Make `rule.level >= 10` the default filter of the SOC's landing dashboard and
the "noise" complaint disappears without deleting any data. If you ever want
Sentinel's split between *incidents* and *raw tables* literally, turn on
`<logall_json>yes</logall_json>` in ossec.conf and enable the `archives`
fileset in Filebeat (already wired to `socblitz-archives-4.x-*` by
`configure-alerts-index.sh`): every event, matched or not, lands in the
archives index for hunting, and you can then push atomic rules to level 2 with
no loss. Budget storage for it — archives are 5–20× the alert volume.

## 3. Response — the "playbook" equivalent

Block 100010/100011 sources automatically (Sentinel's automation rule → here
it is `active-response`). In ossec.conf:

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100010,100011,5712,5763</rules_id>
  <timeout>3600</timeout>
</active-response>
```

Populate `lists/socblitz-trusted-ips` *first* so a scanner or jump host can never
be banned.

## 4. Richness — what the commercial tools have that this box doesn't yet

Sentinel's detections look rich because of the *signal*: Defender for
Endpoint, Entra ID sign-ins, Office 365, cloud audit. This install currently
has **zero agents**; the only source is the manager's own syslog. In order of
impact:

1. **Endpoint telemetry.** Windows: Wazuh agent + **Sysmon** (the SocBlitz Agent
   MSI installs it, see `agent/README.md`) — Wazuh ships hundreds of Sysmon
   rules (process/parent trees, LOLBins, injection, LSASS access) that stay
   dormant without it. Linux: **auditd** with the shipped `audit-keys` list
   (execve, privileged commands, sensitive file access). This alone moves
   Wazuh from "syslog collector" to EDR-lite.
2. **Identity & cloud modules.** The manager modules for Office 365, Azure /
   Entra, AWS CloudTrail, GCP and GitHub are still active even though their
   dashboard sections are hidden — the alerts land in the same index with
   their own rules and MITRE tags. Sign-in anomalies, MFA changes, mailbox
   rules, IAM changes: this is where Sentinel earns its keep, and it is
   configuration, not code.
3. **Community rule packs.** SOCFortress's `Wazuh-Rules` (Sysmon, Windows,
   Linux, cloud; MITRE-mapped, derived from Sigma) is the widely used
   drop-in. For anything Sigma-shaped, convert with `pySigma` and its
   community Wazuh backend, then run through the weekly bucket workflow
   above — imported packs need the same tuning pass as stock.
4. **Threat intelligence.** `etc/lists/malicious-ioc/*` is a static sample
   (a few hundred entries). Replace it with a nightly cron that rebuilds the
   CDB lists from feeds (abuse.ch Feodo/URLhaus/ThreatFox, AlienVault OTX,
   or your MISP) — rules `0999-malicious-ioc-rules.xml` already match
   `srcip`/`dstip`/hashes/domains against them. Add the **VirusTotal**
   integration for FIM hashes and, if licensed, **MISP**.
5. **Already in place, keep using it:** GeoIP + MITRE on every alert,
   vulnerability detection with the states index, SCA/CIS, the Case
   Management plugin for the incident object.

## Windows — `socblitz-windows-tuning.xml` + `agent.conf.windows`

The Windows ruleset is 1,208 rules in 24 files, but most are dormant until a
specific product reports (Vipre, McAfee, Exchange…). The surface that
actually decides noise vs signal is Security (4xxx), System, Sysmon,
PowerShell and Defender — and its stock shape is "one alert per event at the
event's own severity". This pack re-levels 27 stock rules, classifies logons,
adds 1-hour correlation and 9 high-value detections, and drops the
per-second events at the agent. Every rule below was verified on the live
engine with `test/run-windows-tests.sh` (31 scenarios).

### A. Re-levelled stock rules (`overwrite="yes"`, conditions copied verbatim)

| Was | Now | Rule | Why |
|---|---|---|---|
| 3 | 2 | 60137 logoff (4634/4647) | one per logon, never a triage item |
| 5 / 10 | 3 / 7 | 60011 / 60014 generic ERROR events, ×8 | app and driver errors are ops telemetry |
| 10 / 12 | 8 / 10 | 60012 / 60015 generic CRITICAL, ×4 | Kernel-Power 41 etc. — visible, not paged |
| 5, 10, 10 | 3, 7, 6 | 61102 / 61110 / 61111 System channel error & multiples | same |
| 10 / 10 | 7 / 6 | 60206 / 60207 Security channel error & warning multiples | same |
| 3 | 2 | 61104 service start type changed (7040) | BITS/Defender/TrustedInstaller flip constantly; **child 100115 keeps the ones that matter** |
| 8 | 5 | 60227 new external device (6416) | every USB stick on every laptop |
| 6 / 6 | 3 / 3 | 92652 / 92657 NTLM network logon | every non-Kerberos share access on a file server |
| 4 | 3 | 92052 cmd.exe from explorer | a user opened a prompt |
| 10 | 7 | 91809 PowerShell FromBase64String | in countless legitimate modules; **child 100119 keeps the malicious shapes** |
| 12 / 14 | 6 / 10 | 91822 / 91823 Invoke-Command / -ComputerName | daily admin remoting |
| 4 | 2–3 | 91815/16/19/20/26/42 Get-Process, $env, Get-ChildItem, Copy-Item, Get-Item | cmdlets, not detections |
| **5** | **12** | **63103 / 63104 audit log cleared (1102 / 104)** | the rules that actually fire for log clearing were level 5 (see quirk 3 below) |
| 9 | 12 | 60117 audit log cleared (documented rule) | consistency; unreachable in practice |

### B. 4624 logon classification (children of 60106 and 92651)

| Rule | Level | What |
|---|---|---|
| 100103 | 10 | **Kerberoasting**: 4769 RC4 (0x17) service ticket for a real service account |
| 100104 | 10 | **RDP (type 10) from a non-private address** |
| 100100 | 0 | machine-account logons (`WS17$`) |
| 100101 | 2 | network/batch/service (3/4/5) logons by accounts, non-NTLM — counted, not indexed |
| 100102 | 1 | every other 4769 |

Interactive (2), unlock (7), RDP from private ranges and NTLM network logons stay visible at level 3.

### C. Correlation over one hour (Windows failures carry `win.eventdata.ipAddress`)

| Rule | Level | Fires when |
|---|---|---|
| 100111 | 10 | password spraying — one address, 8+ different accounts |
| 100110 | 11 | brute force — 10 failures from one address (stock 60204 needs 8 in 4 min) |
| 100112 | 12 | 3 different accounts locked out within 15 min |
| 100113 | 12 | **a logon succeeds** from an address with a brute-force alert in the last hour |

### D. High-value children

| Rule | Level | What |
|---|---|---|
| 100115 | 10 | 7040: Defender / firewall / event log / Sysmon / Wazuh service set to *disabled* |
| 100116 | 12 | 7045: service installed from a user-writable path, via an interpreter, or a PsExec/PAExec-style name |
| 100117 | 10 | 4698: scheduled task whose action is an interpreter or a user-path binary |
| 100118 | 2 | 4616 time change by LOCAL SERVICE/SYSTEM/machine accounts |
| 100119 | 12 | 4104 script block: `-enc <base64>`, download-and-execute, AMSI bypass, reflective load, Invoke-Mimikatz/Kerberoast/BloodHound… |
| 100130 | 2 | 4625/4771 from `lists/socblitz-trusted-ips` — suppressed and not counted |

### E. Collection profile (`agent.conf.windows`)

Drops 4689, 5152/5157/5158, 5379/5381/5382, 4627, 4798/4799 on top of the
stock Security exclusions; collects Sysmon, PowerShell 4103/4104, Defender
and WMI-Activity. A commented DC variant suppresses 4768 and all non-RC4
4769s (the only ones a rule uses). Install as a shared group `agent.conf`
(instructions in the file). **Sysmon and PowerShell script-block logging are
prerequisites** — without them roughly 300 shipped rules can never fire.

### Engine quirks you must design around (all verified on 4.14.7)

1. **Level-0 children are evaluated first, then the rest highest-level
   first.** A level-0 "ignore" rule pre-empts every detection for the same
   event. Stock 92651 (any 4624 with an IPv4) is such a rule — it already
   silences most network logons, and any 4624 detection has to hang off it
   too (`<if_sid>60106,92651</if_sid>`). Under the PowerShell parent, 91807
   (Get-ItemProperty) and 91812 (Remove-Item) are level 0 — 100119 hangs off
   them as well, or a script that also touches the registry is swallowed.
2. **An event enters either the `if_matched_sid` list or the
   `if_matched_group` lists, never both.** Nothing watches 60122/60131 by
   sid, so group counters work for Windows — adding an `if_matched_sid` on
   either would silently kill them and stock 60204.
3. **`if_matched_group` watchers are wired at load time** (`OS_MarkGroup`):
   a member defined later in the file is never counted. And a sibling that
   matches inside its `ignore` window re-alerts as the parent and stops the
   search. Hence 100110 is defined after 100111 and sits one level above it.
4. **The documented "log cleared" rule 60117 never fires**: the level-0
   Eventlog-provider branch (60017 → 63108 → 63103) owns 1102 first. Same for
   104 (60007 → 63100 → 63104). Re-level those.
5. **`wazuh-logtest` cannot test any of this** — event-channel input bypasses
   `DecodeWinevt`. `test/inject-winevt.py` speaks the agent protocol to the
   analysisd socket instead; `test/run-windows-tests.sh` is the suite.

### Not touched, on purpose

Sysmon rules (0800–0950) are left at stock levels: they are mostly specific
already, and their noise is environment-dependent (which parents spawn
cmd.exe legitimately, which paths are normal). Run agents with Sysmon for a
week, then feed the weekly top-rules query into the bucket workflow above.
The same goes for Defender (0600) and Firewall (0602).

## FortiGate — `socblitz-fortigate-tuning.xml` + `socblitz-fortigate-decoders.xml`

FortiOS 6/7 syslog hits the stock `fortigate-firewall-v5` decoder and the
`816xx` rules (0391). Measured with `wazuh-logtest` before touching anything:

| Event | Stock outcome | Now |
|---|---|---|
| app-control *pass* (one per session per app) | **level 3 alert** | 1 |
| app-control *block* (social media, streaming) | 5 | 3 |
| web-filter block, any category | 6 | 3 — security categories → 7/10 |
| **botnet application ALLOWED** | **3 "App passed by firewall"** | **12** |
| DNS filter block of a botnet / malicious domain | **no rule (level 0)** | **10** |
| conserve mode, reboot, interface down | **no rule** | 10 / 7 / 8 |
| IPS "attack detected", any severity incl. info in monitor mode | 11 | 12 crit/high · 7 medium · 4 low |
| IPS "attack dropped" | 6 | 8 crit/high · 3 low |
| malware detected but *passed through* | 6 (same as blocked) | 12 |
| admin login from a public address | 3 (same as LAN) | 12 |
| admin / VPN brute force | needs 18 failures in 45 s | 10 in 1 h; spraying; success-after-failures → 12 |
| admin account created/changed, firewall policy edited | 3 "configuration changes" | 10 / 6 |
| inbound port scan | nothing | 8 (20 ports from one source in 60 s, all denied) |
| logout, SSL fatal alert, "multiple traffic events" | 4 / 7 / 3 | 2 / 3 / 1 |

Two things worth knowing about the stock FortiGate ruleset:

- **The newer `446xx` rules (botnet, conserve mode, HA failover, interface
  down…) never fire for FortiGate syslog.** They need the `fortiddos-like`
  decoder, whose prematch expects `devid=` *before* `date=`; FortiGate emits
  `date= time= devname= devid=`, so the v5 decoder wins. The important ones
  are re-implemented here against the fields that actually exist.
- The v5 decoder does not extract `catdesc`, `qname`, `botnetdomain`,
  `botnetip`, `ipaddr`, `name`, `method`. `socblitz-fortigate-decoders.xml` adds
  them. **Local child decoders must reuse the stock name
  (`fortigate-firewall-v5`)** — analysisd applies every same-named sibling,
  but a differently named child only runs if it is the first to match, and
  the stock children always match first.

Collection: point the FortiGate at the manager (`config log syslogd setting`
→ `set server <manager>`, `set format default`, `set facility local7`) and
enable a `<remote><connection>syslog</connection><allowed-ips>…` block in
ossec.conf. Traffic logs are level 1 — processed for correlation (the port
scan rule needs them) but never indexed, so they cost CPU, not storage. If
you want denied traffic searchable, either enable the archives index or
raise `81618` to 3 for `action=deny` only.

### Engine quirk 6 (found here, applies everywhere)

When a frequency rule fires, `Search_LastSids` stamps its level on the
matched events, and any later rule of **equal or lower level** walking the
same list stops at the first stamped event. Two frequency rules that share
a list (spraying + brute force on the same failure rule) must therefore be
ordered by level — the one that needs more events sits one level higher
(100203 → 11, as 100110 on Windows). Not a bug to work around once; a design
rule for every composite you write.

Tests: `test/run-fortigate-tests.sh` replays `test/fortigate-samples.log`
(74 lines, 36 checks) through `wazuh-logtest` — FortiGate is plain syslog,
so logtest is faithful, no injection needed.

## Noise reduction — `socblitz-noise-tuning.xml` + `index-filter/`

Measured 2026-10-12: ~25k alerts/day indexed, ~95% of them non-actionable.
Two layers, chosen per rule by **what depends on it**:

1. **Pure noise, nothing correlates on it** → `socblitz-noise-tuning.xml` re-levels the
   stock rule to 2 (`overwrite="yes"`, conditions copied verbatim). Below
   `log_alert_level`, so never in alerts.json/indexer. Covers 4634 logoff (67023),
   type-5 service logons (67024), 4672 special privileges (67028), DNS-client
   timeouts (61109), licensing heartbeat (60642), generic SELinux AVC (80730), PAM
   session open/close (5501/5502), vuln "solved"/"missing info" (23502/23508).
2. **Per-attempt atoms that feed detection** (60122, 60105, 5710, 5762, 5740 and the
   GeoIP copies 100601/100603/100630/100640) must stay ≥ level 3: frequency rules
   (60204, 5712, 100010) need them and **integratord only sees alerts.json**, so
   demoting them would silently kill the GeoIP pack (100631/100632/100650-652).
   They are dropped at **index time** instead: `index-filter/apply-index-filter.sh`
   adds a tagged `drop` processor to the filebeat wazuh-alerts ingest pipeline for
   the IDs in `index-filter/drop-rule-ids.txt` (only if `rule.level <= 8`). They
   remain in `/var/ossec/logs/alerts/` for forensics; the correlated alert is indexed.

`sudo index-filter/apply-index-filter.sh` (edit the list, re-run; `--remove` undoes;
re-run after a filebeat/wazuh-module upgrade, which replaces `pipeline.json`).
The all-in-one installer offers it after the rule packs. On a split install, run
it on each server node with `INDEXER_URL` and `CERTS_DIR` (indexer admin cert),
see `install/02-distributed-ubuntu.md` step 2b.
Side effect: UEBA risk mass and volume-spike baselines see fewer atoms (log2-damped).

## Files

| File | Purpose |
|---|---|
| `socblitz-tuning.xml` | Linux/SSH correlation + suppression rules (IDs 100010–100099) |
| `socblitz-windows-tuning.xml` | Windows re-levels, logon classification, correlation, detections (IDs 100100–100199) |
| `socblitz-fortigate-tuning.xml` | FortiGate re-levels, admin/VPN correlation, IPS/AV/web/DNS/app-control detections, device health, port scan (IDs 100200–100299) |
| `socblitz-fortigate-decoders.xml` | extra FortiOS fields (`catdesc`, `qname`, `botnetdomain`, …) for the v5 decoder |
| `socblitz-geoip-tuning.xml` | country-aware detection on the events re-injected by the GeoIP integration: policy (allowed/blocked countries, privileged accounts), anonymiser ASNs, per-account baseline (new country/ASN, impossible travel), distributed brute force, brute-force-succeeded (IDs 100600–100699); see `geoip/README.md` |
| `geoip/` | manager-level GeoIP enrichment: `custom-geoip.py` integration (MaxMind lookup + classification + baseline) and `install-geoip.sh` (DBs, ossec.conf, then `apply-tuning.sh`) |
| `lists/socblitz-geo-allowed-countries`, `lists/socblitz-geo-blocked-countries`, `lists/socblitz-geo-anonymizer-asn` | CDB sources for the GeoIP rules: `CC:comment` / `ASN:comment` per line |
| `test/run-geoip-tests.py` | 30-scenario end-to-end suite for the GeoIP pack: runs real alerts through the installed integration and checks the rule that fired (~1 min; `--fast` skips the frequency cases) |
| `socblitz-ueba-tuning.xml` | alerts for the UEBA plugin's forwarded events: risk-band escalations (100701-100703), behaviour anomalies (100710-100712), watchlisted entities (100705). Samples in `test/ueba-events.json` |
| `socblitz-monitor-tuning.xml` | SocBlitz Agents endpoint resource monitoring: CPU/memory/disk threshold breaches + recoveries forwarded by the dashboard as `{"socblitz":{…}}` events (IDs 100900–100910). Samples in `test/monitor-events.json` |
| `socblitz-noise-tuning.xml` | stock rules re-levelled to 2 because they are routine noise with no dependants (no new IDs) |
| `index-filter/` | `drop-rule-ids.txt` + `apply-index-filter.sh`: keeps per-attempt atoms that feed correlation out of the indexer |
| `socblitz-workflow-tuning.xml` | alerts for the socblitzWorkflow plugin's `{"socblitz_workflow":…}` events: runs, approvals, containment, kill switch, LIVE switches, workflow incidents (100400-100416), never-firing AR anchor 100419, manager-side IP blocks 100420-100422 |
| `workflow/install-workflow-ar.sh` | registers the timed active-response commands the Workflows plugin calls through the API (`firewall-drop`/`netsh`/`host-deny`/`disable-account` × 600/3600/86400 s, anchored to 100419) + firewall-drop on the manager for 100420-100422; validates, restarts; `--remove` undoes |
| `socblitz-sysmon-tuning.xml` | 101000-101019: every Sysmon process start as a level 3 alert with image, command line, user and parent; Sysmon service started/stopped; failed Sysmon deployment. Test: `test/run-sysmon-tests.sh` |
| `lists/socblitz-trusted-ips` | CDB source: `ip:` or `cidr:` per line — scanners, jump hosts, monitoring; used by both files |
| `agent.conf.windows` | shared agent.conf for the Windows group: Security exclusions, Sysmon/PowerShell/Defender/WMI channels, DC variant |
| `apply-tuning.sh` | installs every `*-tuning.xml` (rules), `*-decoders.xml` and list, registers lists in ossec.conf, validates with `wazuh-analysisd -t`, restarts the manager; rolls the files back on a validation failure |
| `test/inject-winevt.py` | injects synthetic Windows events into the running manager exactly as an agent would |
| `test/run-windows-tests.sh` | 31-scenario end-to-end suite for the Windows pack (≈7 min; `--fast` skips the slow correlation cases) |
| `test/fortigate-samples.log`, `test/run-fortigate-tests.sh` | 36-check logtest suite for the FortiGate pack |
