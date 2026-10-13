#!/usr/bin/env bash
#
# Produces the endpoint side of SocBlitz Forensics: Velociraptor client
# binaries with THIS server's client config embedded, ready to be shipped
# inside the rebuilt Wazuh agent (or installed on their own).
#
# Run on the Velociraptor server host after install-velociraptor-server.sh.
# Output goes to ./agent-bundle/:
#
#   velociraptor-client-windows-amd64.exe   config embedded; installs itself as
#                                           the "SocBlitzForensics" service with
#                                           `velociraptor-client-windows-amd64.exe service install`
#   velociraptor-client-windows-386.exe     same, 32-bit Windows (if published)
#   velociraptor-client-darwin-amd64        macOS Intel, launchd:
#   velociraptor-client-darwin-arm64        macOS Apple Silicon
#                                           `sudo ./velociraptor-client-darwin-* service install`
#   velociraptor-client-linux-amd64         raw Linux binaries; used by the SocBlitz
#   velociraptor-client-linux-arm64         Agent build, which embeds them
#   velociraptor_client_<ver>_amd64.deb     Debian/Ubuntu package (systemd unit
#   velociraptor_client_<ver>_arm64.deb     velociraptor_client.service)
#   velociraptor_client_<ver>_x86_64.rpm    RHEL/Rocky/Alma/Amazon package
#   velociraptor_client_<ver>_aarch64.rpm
#   client.config.yaml                      the merged (white-labelled) config
#   install-*.{ps1,sh}                      one-shot installers used by the
#                                           Wazuh agent rebuild (see README.md)
#   SHA256SUMS
#
# Every binary is the official release for the pinned version; `config
# repack` only appends the config, it doesn't rebuild anything, and works
# cross-platform (Windows/macOS binaries are repacked from this Linux host).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/velociraptor-version.env"
V="${VELOCIRAPTOR_VERSION}"
BIN="${VELOCIRAPTOR_BIN:-/usr/local/bin/velociraptor}"
CLIENT_CONF="${VELOCIRAPTOR_CLIENT_CONFIG:-/etc/velociraptor/client.config.yaml}"
OUT="${SCRIPT_DIR}/agent-bundle"
CACHE="${VELOCIRAPTOR_DOWNLOAD_CACHE:-/var/cache/socblitz/velociraptor}"
BASE="https://github.com/Velocidex/velociraptor/releases/download/v${V}"

# Logs go to stderr so helpers whose stdout is captured (fetch) stay clean.
log()  { echo "[socblitz-agent-bundle] $*" >&2; }
warn() { echo "[socblitz-agent-bundle] WARNING: $*" >&2; }

[[ -x "${BIN}" ]] || { echo "${BIN} not found — run install-velociraptor-server.sh first." >&2; exit 1; }
[[ -f "${CLIENT_CONF}" ]] || { echo "${CLIENT_CONF} not found — run install-velociraptor-server.sh first." >&2; exit 1; }

mkdir -p "${OUT}" "${CACHE}"
# fetch <release asset name> -> path in cache (skips when already there)
fetch() {
  local name="$1" dst="${CACHE}/$1"
  if [[ ! -s "${dst}" ]]; then
    log "Downloading ${name}"
    if ! curl -fsL --retry 3 -o "${dst}.part" "${BASE}/${name}"; then
      rm -f "${dst}.part"
      return 1
    fi
    mv "${dst}.part" "${dst}"
  fi
  echo "${dst}"
}

# ---- White-label the client config ----------------------------------------
# The server generates client.config.yaml with Velociraptor's own service
# names and paths; socblitz-client-overrides.yaml replaces those so endpoints only
# ever show "SocBlitz Forensics". The merged file is what gets embedded below.
OVERRIDES="${SCRIPT_DIR}/socblitz-client-overrides.yaml"
python3 - "${CLIENT_CONF}" "${OVERRIDES}" "${OUT}/client.config.yaml" <<'PY'
import sys, yaml
base, over, out = sys.argv[1:4]
cfg = yaml.safe_load(open(base))
ovr = yaml.safe_load(open(over)) or {}
def merge(dst, src):
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            merge(dst[k], v)
        else:
            dst[k] = v
merge(cfg, ovr)
yaml.safe_dump(cfg, open(out, "w"), default_flow_style=False, sort_keys=False)
PY
CLIENT_CONF="${OUT}/client.config.yaml"
SERVER_URL="$(awk '/server_urls:/{getline; gsub(/^[ \t-]+/, ""); print; exit}' "${CLIENT_CONF}")"
log "Bundling clients v${V} for ${SERVER_URL} (white-labelled: $(basename "${OVERRIDES}"))"

# ---- Single binaries with the config embedded ------------------------------
# Linux is here as well as in the packages below: the SocBlitz Agent build
# (../agent) embeds the raw binary inside the agent package rather than
# installing a second package on the endpoint.
for asset in windows-amd64.exe windows-386.exe darwin-amd64 darwin-arm64 linux-amd64 linux-arm64; do
  src="$(fetch "velociraptor-v${V}-${asset}" || true)"
  if [[ -z "${src}" ]]; then
    warn "no release asset for ${asset} — skipped"
    continue
  fi
  dst="${OUT}/velociraptor-client-${asset}"
  "${BIN}" config repack --exe "${src}" "${CLIENT_CONF}" "${dst}" >/dev/null
  chmod 0755 "${dst}"
  log "  ${dst##*/}"
done

# ---- Linux: proper packages (systemd unit velociraptor_client.service) ------
for arch in amd64 arm64; do
  src="$(fetch "velociraptor-v${V}-linux-${arch}-musl" || fetch "velociraptor-v${V}-linux-${arch}" || true)"
  if [[ -z "${src}" ]]; then
    warn "no Linux ${arch} release asset — skipped"
    continue
  fi
  chmod 0755 "${src}"
  tmpd="$(mktemp -d)"
  "${BIN}" --config "${CLIENT_CONF}" debian client --binary "${src}" --output "${tmpd}" >/dev/null 2>&1 \
    && mv "${tmpd}"/*.deb "${OUT}/" && log "  $(ls "${OUT}"/velociraptor_client_*_"${arch}".deb | xargs -n1 basename)" \
    || warn "deb for ${arch} failed"
  "${BIN}" --config "${CLIENT_CONF}" rpm client --binary "${src}" --output "${tmpd}" >/dev/null 2>&1 \
    && mv "${tmpd}"/*.rpm "${OUT}/" && log "  $(ls -t "${OUT}"/*.rpm | head -1 | xargs basename)" \
    || warn "rpm for ${arch} failed"
  rm -rf "${tmpd}"
done

# ---- One-shot installers the agent rebuild can call -------------------------
cat > "${OUT}/install-windows.ps1" <<'PS1'
# Installs the SocBlitz Forensics (Velociraptor) client as a Windows
# service. Run elevated, from the folder holding velociraptor-client-windows-amd64.exe.
# Safe to re-run: an existing service is replaced.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe  = if ([Environment]::Is64BitOperatingSystem) { 'velociraptor-client-windows-amd64.exe' } else { 'velociraptor-client-windows-386.exe' }
$src  = Join-Path $here $exe
if (-not (Test-Path $src)) { throw "$exe not found next to this script" }
# `service install` copies the binary to the install_path embedded in its
# config ($ProgramFiles\SocBlitz Agent\socblitz-forensics.exe) and registers the
# SocBlitzForensics service, so nothing else has to be staged.
& $src service install
Write-Host 'SocBlitz Forensics (SocBlitzForensics) service installed and started.'
PS1

cat > "${OUT}/install-linux.sh" <<'SH'
#!/usr/bin/env bash
# Installs the SocBlitz Forensics (Velociraptor) client on Debian/Ubuntu
# or RHEL-family Linux from the package next to this script. Run as root.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
arch="$(uname -m)"
if command -v dpkg >/dev/null 2>&1; then
  case "${arch}" in x86_64) a=amd64;; aarch64) a=arm64;; *) echo "unsupported arch ${arch}"; exit 1;; esac
  dpkg -i "${here}"/velociraptor_client_*_"${a}".deb
elif command -v rpm >/dev/null 2>&1; then
  rpm -Uvh "${here}"/velociraptor_client_*."${arch}".rpm
else
  echo "neither dpkg nor rpm found" >&2; exit 1
fi
systemctl enable --now velociraptor_client
echo "velociraptor_client service installed and started."
SH
chmod 0755 "${OUT}/install-linux.sh"

cat > "${OUT}/install-macos.sh" <<'SH'
#!/usr/bin/env bash
# Installs the SocBlitz Forensics (Velociraptor) client as a launchd
# daemon on macOS. Run with sudo, from the folder holding the darwin binaries.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
case "$(uname -m)" in arm64) bin=velociraptor-client-darwin-arm64;; *) bin=velociraptor-client-darwin-amd64;; esac
# Ad-hoc sign: `config repack` invalidates the upstream signature and Apple
# Silicon refuses to exec unsigned arm64 binaries. A Developer ID signature
# applied on a Mac before shipping supersedes this (see ../agent/README.md).
command -v codesign >/dev/null 2>&1 && codesign --force -s - "${here}/${bin}" >/dev/null 2>&1 || true
# `service install` copies the binary to the install_path embedded in its
# config (/Library/Ossec/socblitz/socblitz-forensics) and loads the launchd daemon
# com.socblitz.socblitz-forensics.
install -d -m 0750 /Library/Ossec/socblitz
"${here}/${bin}" service install
echo "SocBlitz Forensics launchd service (com.socblitz.socblitz-forensics) installed and started."
SH
chmod 0755 "${OUT}/install-macos.sh"

( cd "${OUT}" && sha256sum -- * > SHA256SUMS )
echo
log "Bundle ready in ${OUT}:"
ls -la "${OUT}" | awk 'NR>1{printf "  %10s  %s\n", $5, $9}'
log "Fold these into the Wazuh agent rebuild — see ${SCRIPT_DIR}/README.md"
