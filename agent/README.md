# SocBlitz Agent — white-labelled agent packages

`build-socblitz-agents.sh` turns the official Wazuh agent packages into
**SocBlitz Agent** packages for every platform Wazuh documents an agent for, and
bundles the SocBlitz Digital Forensics endpoint client wherever upstream
publishes one for that architecture.

```bash
sudo ../forensics-server/build-agent-bundle.sh   # once: forensics client for THIS server
sudo ./build-socblitz-agents.sh                   # -> ./dist (17 packages)
sudo ./publish-packages.sh                   # serve them + point the dashboard at them
./build-socblitz-agents.sh --list                 # what would be built, and where forensics lands
```

Then open **SocBlitz Agents → Deploy new agent** in the dashboard: it lists these
packages and generates the exact install command per platform.

## What gets built

| Platform | Package | Forensics |
|---|---|---|
| Debian/Ubuntu | `socblitz-agent_<ver>_amd64.deb`, `_arm64.deb` | ✅ |
| Debian/Ubuntu | `socblitz-agent_<ver>_i386.deb`, `_armhf.deb` | — |
| RHEL/Rocky/Alma/SUSE | `socblitz-agent-<ver>.x86_64.rpm`, `.aarch64.rpm` | ✅ |
| RHEL family | `socblitz-agent-<ver>.i386.rpm`, `.armv7hl.rpm` | — |
| Windows | `socblitz-agent-<ver>.msi` (+ `-setup.exe` when NSIS is installed) | ✅ |
| macOS | `socblitz-agent-<ver>.intel64.pkg`, `.arm64.pkg` | ✅ |
| Solaris 10 | `socblitz-agent-<ver>-sol10-i386.pkg`, `-sol10-sparc.pkg` | — |
| Solaris 11 | `socblitz-agent-<ver>-sol11-i386.p5p`, `-sol11-sparc.p5p` | — |
| AIX | `socblitz-agent-<ver>.aix.ppc.rpm` | — |
| HP-UX | `socblitz-agent-<ver>-hpux-11v3-ia64.tar.gz` | — |

"—" means Digital Forensics publishes no client binary for that architecture
(it builds for linux amd64/arm64, windows 386/amd64 and darwin amd64/arm64
only). Those packages are still fully white-labelled; the endpoint simply
gets the agent without live forensics. The build prints which is which, and
`dist/MANIFEST.txt` records it.

## What is and isn't renamed

Renamed — everything an operator sees:

* package name `socblitz-agent`, version `<wazuh>-<rev>socblitz<n>`
* vendor/maintainer/packager, homepage, summary and description
* Windows `ProductName` = **SocBlitz Agent**, `Manufacturer` = SocBlitz
  (so Add/Remove Programs and the installer UI say SocBlitz Agent)
* macOS receipt identifier `com.socblitz.pkg.socblitz-agent`
* Solaris `pkginfo` NAME/VENDOR/EMAIL and the IPS `pkg.summary` /
  `pkg.description` / `info.maintainer`
* a `socblitz-agent.service` systemd alias next to the real unit

**Not** renamed, deliberately:

* the installed tree stays `/var/ossec`, the daemons stay `wazuh-agentd`
  etc., and the unit stays `wazuh-agent.service`. The manager's own remote
  upgrade and restart flows address the agent by those names — renaming them
  produces an agent the manager can no longer manage.
* the Solaris SVR4 `PKG` abbreviation and the IPS FMRI. Those are the
  package's identity inside directory names, indexes and the datastream
  header; changing them needs `pkgmk`/`pkgrepo` on a Solaris host.

On Linux the package `Provides`/`Replaces`/`Obsoletes` the stock
`wazuh-agent`, and the Windows MSI keeps upstream's ProductCode, so
installing the SocBlitz Agent over an existing Wazuh agent upgrades it in place
instead of leaving two products registered. macOS is the exception: it uses
a SocBlitz receipt identifier, so remove a stock Wazuh agent there first.

## How each format is produced

Each format is handled the way that risks the least:

* **deb** — unpacked and repacked. Upstream's maintainer scripts are kept
  verbatim and our forensics hook is *appended*, never merged in.
* **rpm (x86_64, aarch64)** — rebuilt with `rpmbuild` from a spec
  reconstructed out of the original package (`lib/rpm_spec_from.py`), so
  every file's mode, owner and config/ghost/noreplace flag is carried over.
  Verified: the rebuilt package's file attributes differ from upstream's in
  **zero** entries, and `rpm -V` is clean after install.
* **rpm (i386, armv7hl) and AIX** — nothing is added, so only the header
  strings are rewritten in place (`lib/rpm_rebrand.py`). The payload, file
  list, scriptlets, architecture and AIX's `aix6.1` OS tag stay bit-for-bit
  identical. That writer is self-tested: `python3 lib/rpm_rebrand.py
  --selftest <rpm>` re-emits an untouched header and compares it byte for
  byte.
* **Windows** — the MSI's Property and summary streams are rewritten with
  msitools; the optional `setup.exe` (NSIS) installs that MSI and the
  forensics service in one double-click and accepts
  `/S /MANAGER=… /GROUP=… /AGENTNAME=… /REGPASS=…`.
* **macOS** — the flat `.pkg` is rebuilt, but its `Payload` and `Bom` are
  copied across **byte-identically** and the forensics client rides in the
  `Scripts` archive instead, so the file inventory macOS installs from is
  exactly upstream's.
* **Solaris** — edited in place with every member kept at its original
  length, because `pkgmap` records a size and checksum for `pkginfo` and
  `pkg5.index` records a byte offset for each archive member. The one thing
  that legitimately changes, pkgmap's checksum for pkginfo, is recomputed.
* **HP-UX** — a plain tarball, repacked with a SocBlitz readme added.

## macOS packages are unsigned

Editing the archive invalidates the Apple Developer ID signature Wazuh ships
its `.pkg` with, and it cannot be preserved. Sign the output with
**SocBlitz's own** Developer ID Installer certificate on a Mac before
handing it to end users:

```bash
productsign --sign "Developer ID Installer: SocBlitz (TEAMID)" \
    socblitz-agent-<ver>.intel64.pkg socblitz-agent-<ver>.intel64-signed.pkg
xcrun notarytool submit socblitz-agent-<ver>.intel64-signed.pkg \
    --keychain-profile <profile> --wait
xcrun stapler staple socblitz-agent-<ver>.intel64-signed.pkg
```

Deploying through an MDM works without this; a user double-clicking an
unsigned package will be stopped by Gatekeeper.

## Bumping versions

Edit `socblitz-agent.env`:

* `WAZUH_VERSION` / `WAZUH_REVISION` — follow a new upstream agent release.
* `SOCBLITZ_PKG_REVISION` — rebuild the same upstream version with changed SocBlitz
  content (new forensics client, changed hooks).
* `SOCBLITZ_NAME`, `SOCBLITZ_VENDOR`, `SOCBLITZ_EMAIL`, `SOCBLITZ_URL`, `SOCBLITZ_SUMMARY`,
  `SOCBLITZ_DESCRIPTION` — the branding itself.

Then re-run `build-socblitz-agents.sh` and `publish-packages.sh`. Upstream
packages are cached in `/var/cache/socblitz/wazuh-agents`.

## Requirements on the build host

`curl`, `dpkg-deb`, `fakeroot`, `rpm`/`rpmbuild`, `python3`, `cpio`, and —
for the Windows outputs — `msitools` and `nsis`:

```bash
sudo apt-get install -y dpkg-dev fakeroot rpm msitools nsis cpio
```

Nothing has to run on Windows, macOS, Solaris, AIX or HP-UX.
