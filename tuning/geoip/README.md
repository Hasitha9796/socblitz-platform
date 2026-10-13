# GeoIP at the manager — country-aware detection on Wazuh 4.x

Stock Wazuh 4.x geolocates `data.srcip` only in the **indexer ingest
pipeline**, i.e. after analysisd has already evaluated the rules. The map
widget works, but no rule can say "successful login from a country we don't
operate in". (Wazuh 5's engine fixes this natively — `source.geo.*` is added
after decoding — which is exactly the field layout reproduced here, so the
rules port over.)

## How it works

```
alert with a public IP (60122 / 5716 / FortiGate VPN / Office365 / AWS …)
  └─ wazuh-integratord  ─►  integrations/custom-geoip.py          (~100 ms, one at a time)
        · picks the IP: data.srcip, win.eventdata.ipAddress, aws.sourceIPAddress,
          office365.ClientIP, okta.client.ipAddress, … (configurable order)
        · drops private/reserved addresses and its own events
        · MaxMind GeoLite2 City + ASN lookup (etc/geoip/*.mmdb)
        · classifies the source alert: source.kind    login_success | login_failure | other
                                        source.channel windows | ssh | vpn | cloud | web | network
        · computes what analysisd cannot (geo.flags):
              privileged        account matches privileged_users_regex
              hosting           ASN organisation matches hosting_org_regex (datacenter / VPN)
              new_country_user  first login of this account from this country in 90 d
              new_asn_user      first login of this account from this ASN
              new_country_org   nobody has ever logged in from this country (after 7 d learning)
              impossible_travel ≥ 500 km from the account's previous login at ≥ 900 km/h
                                (geo.travel.km / hours / speed_kmh / from_country / from_ip)
          successful logins update a per-account baseline: etc/geoip/state/baseline.json
        · injects a 2nd event into analysisd:
              {"integration":"geoip","srcip":…,"dstuser":…,
               "geo":{country_iso_code,country_name,city_name,region_*,continent_*,
                      timezone,location{lat,lon},flags,travel{…}},
               "as":{number,organization.name},
               "source":{kind,channel,alert_id,timestamp,rule{id,level,description,groups}}}
  └─ socblitz-geoip-tuning.xml (100600–100699) matches the 2nd event ~0.2 s later
```

The original alert is untouched; the enriched one is attributed to the same
agent, so `agent.name` filters keep working.

## Rules

| Rule | Lvl | Fires on | Needs |
|---|---|---|---|
| 100601 | 3 | any non-login alert with a public source (IDS/WAF/firewall/web) — makes `data.geo.*` / `data.as.*` searchable | |
| 100602 / 100603 | 3 | successful / failed login, geo-tagged | |
| **Successful logins** | | | |
| 100612 | 13 | **privileged** account from outside the allowed countries | `privileged` flag + allowed list |
| 100611 | 12 | login from a **blocked** country | blocked list |
| 100620 | 12 | **impossible travel** vs the account's previous login | baseline |
| 100617 | 10 | first login **ever** from this country for the organisation | baseline (after 7 d) |
| 100610 | 10 | login from outside the allowed countries | allowed list |
| 100614 | 9 | login from an AS in `socblitz-geo-anonymizer-asn` (VPN / hosting) | ASN list |
| 100613 | 9 | login from an AS whose name looks like hosting / VPN | `hosting` flag |
| 100615 | 8 | first login of this account from this country | baseline |
| 100616 | 6 | first login of this account from this network (ASN) | baseline |
| **Failed logins / other** | | | |
| 100630 | 7 | failed login from a blocked country | blocked list |
| 100640 | 8 | non-login activity from a blocked country | blocked list |
| **Correlation** (all agents, `global_frequency`) | | | |
| 100631 | 10 | 10+ failed logins from *different IPs* in the *same country* in 5 min — distributed brute force / spraying | |
| 100632 | 9 | 5+ failed logins on a privileged account from outside the allowed countries in 10 min | |
| 100641 | 10 | 20+ network/web alerts from different IPs in one country in 10 min — coordinated scanning | |
| 100652 | 14 | privileged login from outside allowed **after 3+ failures from that IP** (15 min) — brute force succeeded | |
| 100650 | 13 | login from a blocked country after 3+ failures from that IP | |
| 100651 | 12 | login from outside allowed after 5+ failures from that IP | |

Only one of these alerts per event (the most severe — see quirks). Every
alert carries MITRE ids and the usual PCI/GDPR/HIPAA/NIST/TSC tags; the
`geoip_*` groups (`geoip_login`, `geoip_login_failed`, `geoip_activity`,
`geoip_policy`, `geoip_travel`, `geoip_baseline`, `geoip_anonymizer`,
`geoip_bruteforce`, `geoip_recon`, `geoip_compromise`) are for dashboards
and for response rules.

## Lists (CDB, `key:comment` per line, re-run `apply-tuning.sh` after editing)

| List | Used by |
|---|---|
| `lists/socblitz-geo-allowed-countries` | 100610, 100612, 100632, 100651, 100652 — where users are expected to log in from. **Edit this first**; the placeholder is `LK US GB AU --`. |
| `lists/socblitz-geo-blocked-countries` | 100611, 100630, 100640, 100650 — high-risk / sanctioned / never-expected |
| `lists/socblitz-geo-anonymizer-asn` | 100614 — VPN providers, bullet-proof hosters, big clouds; extend from the `as.number` / `as.organization.name` of your own alerts |

## Install

```
sudo ./install-geoip.sh                                                   # DBs from the wazuh-indexer package
sudo ./install-geoip.sh --city GeoLite2-City.mmdb --asn GeoLite2-ASN.mmdb  # your own copies (file or https URL, .gz ok)
sudo ../test/run-geoip-tests.py                                           # 30 end-to-end scenarios, ~1 min
```

The installer pip-installs `maxminddb` into the framework python, drops the
scripts in `/var/ossec/integrations`, creates `etc/geoip/state/` (wazuh-owned,
for the baseline), appends the `<integration>` block to ossec.conf once and
runs `../apply-tuning.sh` (rules, lists, `wazuh-analysisd -t`, restart).

**Database freshness.** The indexer's bundled `GeoLite2-City.mmdb` is what
OpenSearch ships and is from **2019**. Country-level answers are still mostly
right; cities and ASNs drift. For current data, create a free MaxMind
account, download `GeoLite2-City` and `GeoLite2-ASN` (mmdb) and pass them
with `--city/--asn`; the script is idempotent, so a monthly cron of the same
command keeps them fresh. `test/run-geoip-tests.py` documents the IPs it
relies on — a newer database may move one of them.

## Tuning knobs

* **Which alerts get looked up** — the `<group>` filter in the `<integration>`
  block (`GROUPS_FILTER` in `install-geoip.sh`). Every match forks a python
  process (~100 ms, serialised by integratord). During a live RDP brute force
  at ~8 alerts/s the box (4 cores) kept up without backlog; keep the filter to
  groups that carry a remote IP.
* **Script behaviour** — optional `/var/ossec/etc/geoip/config.json` overrides
  any key of `DEFAULTS` in `custom-geoip.py`: `src_fields` / `dst_fields`
  order, `keep_private`, `privileged_users_regex`, `hosting_org_regex`,
  `travel_min_km` / `travel_max_kmh`, `state_days`, `org_learning_days`.
* **Baseline** — `etc/geoip/state/baseline.json`; delete it to relearn (the
  7-day `new_country_org` learning period restarts). Successful logins only;
  failures never shape the baseline.
* **Debug** — run it by hand with `debug` as the 4th argument:
  `sudo -u wazuh /var/ossec/integrations/custom-geoip <alert.json> x x debug`
  logs to `/var/ossec/logs/integrations.log`.

## analysisd quirks this pack designs around (all verified on 4.14.7, source-checked)

1. Only the deepest matching rule alerts, and among siblings analysisd checks
   the **highest level first and stops at the first match**. Every "success"
   rule is therefore a direct child of 100602 with a distinct level that
   encodes its priority; combinations (blocked country + impossible travel)
   yield the higher one only.
2. `if_matched_sid` only sees events whose **final** rule is that sid — an
   event that fell through to a child (e.g. 100630) is invisible to a rule
   watching the parent (100603). The correlation rules therefore use
   `if_matched_group` on a class group (`geoip_login_failed`, …) that every
   leaf carries. And an event is recorded in a sid list *or else* the group
   lists, never both (`analysisd.c`), so no leaf may be referenced by
   `if_matched_sid` at all.
3. `if_matched_group` is wired at **load time into the rules already loaded**
   (`OS_MarkGroup`), so the correlation rules are defined last in the file.
4. Frequency rules count **per agent** unless `<global_frequency />` is set —
   mandatory for "many IPs in one country" across the estate.
5. `frequency="N"` fires on the N-th matching event and then marks those
   events consumed: the next events fall back to the leaf rule until the
   timeframe expires (so tests check the batch, not the last event).
6. `<same_user/>` compares **`dstuser`** (the account being logged into), so
   the script emits the account there; `srcuser` only when the source had one.
7. OS_Regex has no `(a|b)` groups — alternations use `type="pcre2"`.
8. JSON_Decoder turns numbers into strings: `data.geo.location.lat` is `"9"`.
   Fine for rules; the indexer still fills its own `GeoLocation` geo_point
   from `data.srcip`, so the map widget works for the enriched alerts too.
9. Rules 100602/100603 must not be tagged `authentication_success/failed`:
   those groups are in the integratord filter and would feed every enriched
   alert back into the script (the loop guard skips it, but it is a wasted
   fork per event).
