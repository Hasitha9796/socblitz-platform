# SocBlitz Vulnerability & Patch — vulnerability exposure and patch management for the Wazuh dashboard

A dashboard plugin (`socblitzPatch`) that gets its own **SocBlitz Vulnerability** section
in the left navigation. It joins two things the platform already has but
never connects: what the manager's **vulnerability detector** found on every
host, and the updates each endpoint can **actually install right now**
(read from the endpoint itself over SocBlitz Forensics / Digital Forensics). On top of
that it runs the patching: on-demand or scheduled jobs, reboot policies,
per-host compliance scores, patch SLAs and Wazuh alerts for the lot.

The stock "Threat intelligence › Vulnerability detection" app is hidden by
the branding; this replaces it and adds the patch side.

## What it does

**Vulnerabilities.** The detector's `wazuh-states-vulnerabilities-*` index is
aggregated every 30 minutes (configurable) into one document per CVE
(severity, CVSS, description, affected hosts × packages, first detection,
SLA due date) and per-host severity counts. Nothing is copied row by row —
a kernel package with 8 000 CVEs costs one aggregation bucket.

**Endpoint scans.** Every host with a Forensics client online is scanned on
a schedule (default every 6 h, plus *Scan now*) with the
`SocBlitz.Patch.Exec` artifact running `server/scripts/scan.sh` / `scan.ps1`:

| Platform | Source | Security flag | Reboot pending |
|---|---|---|---|
| Debian / Ubuntu | `apt-get -s dist-upgrade` after `apt-get update` | candidate comes from a `*-security` archive | `/var/run/reboot-required` |
| RHEL / Fedora / Amazon | `dnf`/`yum check-update` (+ `--security`) | in the `--security` list | `needs-restarting -r`, else newest kernel ≠ running |
| SUSE | `zypper lu` / `zypper lp --category security` | security patches pending | `zypper needs-rebooting` |
| Alpine | `apk version -l '<'` | — | newest module dir ≠ running kernel |
| Windows | Windows Update Agent COM API (`IsInstalled=0`), no PSWindowsUpdate needed | category *Security Updates* / *Critical Updates* or an MSRC severity | WUA `RebootRequired`, CBS, Auto Update, pending file renames |
| macOS | `softwareupdate -l` | *Recommended* | — |

The result is one row per host × update (`wazuh-socblitz-patch-updates`) with
current/candidate version, source, size/KB/title on Windows, and the CVEs the
detector ties to that package on that host — so a CVE row can say "fixable on
3 of 5 hosts" and a host row can say "this update fixes 12 CVEs".

**Patching.** A run installs a selection on a target set:

* selection: *all security updates*, *every update*, *specific packages /
  KBs / update ids*, or *whatever fixes these CVEs*;
* targets: hosts, agent groups, or the whole fleet;
* reboot policy: never / if the update requires it / always (60 s delay so
  the endpoint reports first);
* the selection is resolved per host from its last scan minus exclusions
  (per-row *Exclude* and global patterns in Settings) into an explicit
  package list, so the run record shows exactly what each host was asked for;
* `apply.sh` uses `apt-get install --only-upgrade` / `dnf upgrade` /
  `zypper up` / `apk upgrade` / `softwareupdate -i` with non-interactive
  flags and reports installed (from/to by diffing the package database),
  failed, and whether a reboot is now required; `apply.ps1` downloads and
  installs through WUA and reports per-update result codes;
* after a patch the host is re-scanned (cached index, fast) and the picture
  updates immediately.

**Jobs** are saved runs with a schedule (manual, once, every N hours, or
5-field cron for a maintenance window). Run history keeps every target's
output.

**Compliance score** per host (0–100, explainable — every deduction is listed):

| Finding | Points |
|---|---|
| pending security update | 4 each, max 40 |
| other pending update | 1 each, max 10 |
| critical / high / medium CVE past its SLA | 10 / 5 / 2 each, max 30 / 20 / 10 |
| open CISA KEV CVE | 5 each, max 20 |
| reboot pending | 10 (15 once past the grace period) |
| never scanned / scan older than 2× the interval | 20 / 10 |

Bands: compliant ≥ 90, at risk ≥ 60, else non-compliant (thresholds and SLA
days per severity in Settings).

**Wazuh alerts** (`tuning/socblitz-patch-tuning.xml`, ids 100800–100816) from
`{"socblitz_patch": {...}}` events sent through the API: patch run failed (7) /
succeeded (3), new security updates for a host (5), reboot pending longer
than the grace period (6, daily), SLA breach critical (9) / high (7, daily
per host), host became non-compliant (7) / at risk (4) / compliant (3),
reboot issued (5), CISA KEV CVE on the fleet (10, 12 with ransomware use),
exception recorded (3) / expired (5), rollout ring passed (3) / halted (8).
`tuning/test/run-patch-tests.sh` checks all sixteen.

## Risk-based prioritisation, accuracy and lifecycle (1.1)

What commercial VM / patch tools (Qualys VMDR TruRisk, Tenable VPR, Rapid7
Active Risk, ManageEngine / Action1 / Automox / Ivanti rollouts) do on top of
a CVE list, built on the same data:

**Running-kernel attribution** (Settings › *Count only the running kernel*,
on by default). The detector reports every installed kernel package; only the
running one is exploitable. Per host the engine reads `uname -r` (scan, else
the manager's `os.uname`), finds the kernel packages that are installed but not
running (`linux-image-<abi>-*`, `kernel`/`kernel-core` by version) and leaves
their findings out of every count (shown apart, never hidden). When a newer
kernel is installed but not booted, the running kernel's CVEs that the newer
one lacks are marked **fixed by reboot**. If no installed kernel matches the
running one (custom kernel, odd naming) nothing is left out for that host.

**Vendor-fix reconciliation.** A finding whose condition says
`Package less than X` has a published fix. If the host's repositories don't
offer it the host page says so: *missing security pocket / pinned mirror* or,
when X is an `esm` version, *Ubuntu Pro (ESM) only*.

**Sticky first detection.** The detector rewrites `detected_at` when it
re-scans; SLA clocks use the plugin's own first-seen per CVE × host
(`host_detected` on the CVE doc), and past-SLA counts are CVEs per host.

**Threat intel** (`server/services/intel.ts`, daily, persisted to
`wazuh-socblitz-patch-intel`): CISA KEV catalog and FIRST EPSS (fleet CVEs only).
KEV CVEs get the KEV SLA (default 14 days) and alert once (100811, 100812 if
ransomware-linked). Without internet the last saved values are used.

**Risk 0–100 per CVE** (`cveRisk` in `common/index.ts`, every point listed in
`risk_factors`): CVSS × 5, + 30 KEV (+5 ransomware) or EPSS percentile
(≥99 % +22, ≥95 % +16, ≥90 % +12, ≥80 % +8, ≥50 % +3), + (criticality − 3) × 5
of the most critical affected asset, + 5 internet-facing.
**P1** = KEV or ≥ 80 · **P2** ≥ 60 · **P3** ≥ 45 · **P4** below.
**Host risk 0–1000**: worst CVE × 5 + 25/P1 (max 250) + 5/P2 (max 150) + P3/2
(max 100), × criticality/3 (× 1.2 internet-facing). Criticality 1–5 comes from
agent groups (Settings) or is set on the host page with owner and exposure.

**Exceptions** (`wazuh-socblitz-patch-exceptions`, tab *Exceptions*): risk
accepted / false positive / mitigated, per CVE for all hosts or one host, with
a justification. Risk acceptances and mitigations must expire (max days in
Settings); expiry alerts (100814). Excepted findings leave SLA, compliance and
risk counts.

**Staged rollouts** (job › *Staged rollout*): rings run in order; after a
ring finishes the job soaks for N hours, then promotes if ≥ X % of its hosts
succeeded, else halts (100816). With *approve tested only* later rings install
just what earlier rings installed successfully (test-and-approve). A ring
targeting *every host* means everyone not covered yet. Promote now / abort from
the Jobs tab.

**Risk-based selection** (job › *What to install* › *Risk-based*): every
update that fixes a P1 (or P1–P2, …) or only-KEV CVE — e.g. an
"auto-remediate KEV every 6 h" job.

**Reports** tab: MTTR by severity and for KEV, % fixed within SLA, open
findings by age, daily posture (priority split, fleet risk, mean compliance)
from `wazuh-socblitz-patch-history`, feed status, and the CVE register as CSV
(`GET /api/socblitz_patch/export/cves.csv`). A remediation is a CVE × host that
disappeared (`wazuh-socblitz-patch-remediations`); disappearances caused by
toggling the kernel filter or an empty detector index are not counted.

## Pages

* **Overview** — critical/high CVEs, past-SLA, fixable now, security updates
  pending, reboots pending; compliance split; detections per day; hosts
  needing attention; most widespread CVEs and packages; recent runs; engine
  state with *Sync now* / *Scan fleet now*.
* **Vulnerabilities** — every CVE with severity, CVSS, packages, hosts,
  fixable hosts, detection age and SLA; filters and search; select CVEs →
  *Patch* (a `cves` run on the fixable hosts). CVE page: description, links
  (vendor, Wazuh CTI, NVD), every host × package with "update to X" or "no
  update pending".
* **Hosts** — compliance bar with the deductions on hover, CVE counts,
  past-SLA, security/total updates, reboot, last scan, client state; select →
  *Scan*, *Install security updates*, *Reboot pending*. Host page: facts,
  score explained, available updates (select → install with reboot policy,
  exclude), vulnerabilities with fix availability, run history.
* **Available updates** — fleet-wide by host (select → install) or rolled up
  by package (*Install everywhere*).
* **Patch jobs** — jobs and run history.
* **Settings** — scan interval / index refresh / timeouts, sync interval and
  index pattern, SLA days per severity, compliance thresholds, reboot grace,
  default reboot policy, global exclusion patterns, alert forwarding.

Read-only users (see `install/create-soc-user.sh`) see everything; scanning,
patching, rebooting, excluding, jobs and settings need a role in
`socblitz_patch.writeRoles`.

## How it talks to things

1. **Indexer, server-side, internal user** — reads the detector's
   `wazuh-states-vulnerabilities-*` (kibanaserver can read `wazuh-*`) and
   owns `wazuh-socblitz-patch-{hosts,updates,cves,jobs,runs,settings}`.
2. **Digital Forensics, server-side, through socblitzForensics** (optional
   dependency, same contract socblitzAgents uses) — one artifact,
   `SocBlitz.Patch.Exec`, registered at start; the scripts travel as the
   artifact's `Script` parameter and their JSON arguments as `Args`
   (`argv = [interpreter, script-file, args-file]`, nothing is spliced into
   a command line; package names are validated server-side against
   `^[A-Za-z0-9][A-Za-z0-9.+:~_{}-]*$`). Without socblitzForensics the
   vulnerability views still work and everything else says so.
3. **Wazuh manager API, server-side** — agent list (targets, groups, OS) and
   `POST /events` for the alerts, with the dashboard's own credentials from
   the wazuh plugin's `wazuh.yml`.

## Configuration (`/etc/wazuh-dashboard/opensearch_dashboards.yml`, keys `socblitz_patch.*`)

```yaml
socblitz_patch.vulnPattern: wazuh-states-vulnerabilities-*   # overridable in Settings
socblitz_patch.wazuhAppConfigPath: /usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml
socblitz_patch.scheduler: true          # run sync / scans / jobs on THIS node (one node only)
socblitz_patch.concurrency: 8           # endpoints scanned or patched at once
socblitz_patch.writeRoles: ["all_access"]
```

All keys are optional. Don't add any of them before the plugin is installed —
OSD refuses to start on config keys it doesn't know.

## Building

```bash
./build.sh                    # Docker; reuses the OSD 2.19.5 builder image
# -> ../socblitzPatch-2.19.5-<version>.zip ; then: sudo ../install-plugins.sh
sudo ../../tuning/apply-tuning.sh   # installs socblitz-patch-tuning.xml on the manager
```

Type-check before building (plugin-helpers doesn't): copy the sources into
the builder image and run `tsc` with a tsconfig that includes only
`common` + `server` or `common` + `public`; the public side needs TypeScript
≥ 5 (OSD's own 4.0 chokes on newer `.d.ts` files in node_modules and then
hides every semantic error).

## Notes and limits

* "Fixable" means *the vulnerable package has an update pending in the
  host's repositories*. A CVE with no fixed version published yet (very
  common for Ubuntu kernel CVEs) shows "no update pending" — that is the
  truth, not a gap.
* Windows third-party software (FortiClient, browsers…) is reported by the
  detector but not patched by Windows Update; those CVEs stay "no update
  pending" until the vendor package is upgraded by other means (SocBlitz Agents
  scripts).
* `linux-image-<version>` CVEs are matched by exact package name; the
  kernel meta-package update (`linux-image-generic`) does not count as a fix
  for them, so kernel CVEs clear after the new kernel is installed *and* the
  host has rebooted and the detector re-scanned.
* A first Windows Update search can take several minutes; the scan timeout
  defaults to 15 min and Windows scans run with `refresh` = online search.
