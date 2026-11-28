#!/usr/bin/env bash
#
# Builds the white-labelled SocBlitz Agent packages for every platform Wazuh
# documents an agent for, bundling the SocBlitz Digital Forensics endpoint
# client wherever upstream publishes one for that architecture.
#
#   sudo ./build-socblitz-agents.sh                 # everything
#   sudo ./build-socblitz-agents.sh deb rpm         # only these families
#   ./build-socblitz-agents.sh --list               # what would be built
#
# Families: deb rpm windows macos solaris aix hpux
#
# Inputs  : official Wazuh agent packages (downloaded and cached in
#           /var/cache/socblitz/wazuh-agents) + ../forensics-server/agent-bundle
# Outputs : ./dist/ plus dist/MANIFEST.txt and dist/SHA256SUMS
#
# Run ../forensics-server/build-agent-bundle.sh first — the forensics client must
# already carry this deployment's server config.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${HERE}/socblitz-agent.env"
export WAZUH_VERSION WAZUH_REVISION SOCBLITZ_PKG_REVISION SOCBLITZ_WIN_PKG_REVISION SOCBLITZ_NAME SOCBLITZ_PKG_NAME \
       SOCBLITZ_VENDOR SOCBLITZ_CONTACT SOCBLITZ_EMAIL SOCBLITZ_URL SOCBLITZ_SUMMARY SOCBLITZ_DESCRIPTION

CACHE="${WAZUH_PKG_CACHE:-/var/cache/socblitz/wazuh-agents}"
DIST="${SOCBLITZ_AGENT_DIST:-${HERE}/dist}"
VR_BUNDLE="${VR_BUNDLE:-${HERE}/../forensics-server/agent-bundle}"
PAYLOAD_DIR="${HERE}/payload"
BASE_URL="https://packages.wazuh.com/4.x"
export DIST VR_BUNDLE PAYLOAD_DIR

# shellcheck disable=SC1091
export HERE
for f in common build-deb build-rpm build-msi build-macos build-solaris build-hpux; do
  source "${HERE}/lib/${f}.sh"
done

MANIFEST="${DIST}/MANIFEST.txt"
record() {
  local f="$1" forensics="$2"
  sed -i "\|^$(basename "${f}") |d" "${MANIFEST}"
  printf '%-52s %10s  forensics:%s\n' "$(basename "${f}")" "$(stat -c%s "${f}")" "${forensics}" >> "${MANIFEST}"
  log "built $(basename "${f}") (forensics: ${forensics})"
}

# family|source filename|url path|arch label|velociraptor arch ("" = none)
TARGETS=(
  "deb|wazuh-agent_${WAZUH_VERSION}-${WAZUH_REVISION}_amd64.deb|apt/pool/main/w/wazuh-agent|amd64|x86_64"
  "deb|wazuh-agent_${WAZUH_VERSION}-${WAZUH_REVISION}_arm64.deb|apt/pool/main/w/wazuh-agent|arm64|aarch64"
  "deb|wazuh-agent_${WAZUH_VERSION}-${WAZUH_REVISION}_i386.deb|apt/pool/main/w/wazuh-agent|i386|"
  "deb|wazuh-agent_${WAZUH_VERSION}-${WAZUH_REVISION}_armhf.deb|apt/pool/main/w/wazuh-agent|armhf|"
  "rpm|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.x86_64.rpm|yum|x86_64|x86_64"
  "rpm|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.aarch64.rpm|yum|aarch64|aarch64"
  "rpm|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.i386.rpm|yum|i386|"
  "rpm|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.armv7hl.rpm|yum|armv7hl|"
  "windows|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.msi|windows|x86_64|x86_64"
  "macos|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.intel64.pkg|macos|intel64|intel64"
  "macos|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.arm64.pkg|macos|arm64|arm64"
  "solaris|wazuh-agent_v${WAZUH_VERSION}-sol10-i386.pkg|solaris/i386/10|sol10-i386|"
  "solaris|wazuh-agent_v${WAZUH_VERSION}-sol10-sparc.pkg|solaris/sparc/10|sol10-sparc|"
  "solaris|wazuh-agent_v${WAZUH_VERSION}-sol11-i386.p5p|solaris/i386/11|sol11-i386|"
  "solaris|wazuh-agent_v${WAZUH_VERSION}-sol11-sparc.p5p|solaris/sparc/11|sol11-sparc|"
  "aix|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}.aix.ppc.rpm|aix|ppc|"
  "hpux|wazuh-agent-${WAZUH_VERSION}-${WAZUH_REVISION}-hpux-11v3-ia64.tar.gz|hp-ux|ia64|"
)

WANT=("$@")
wanted() {
  [[ ${#WANT[@]} -eq 0 ]] && return 0
  local f="$1"; for w in "${WANT[@]}"; do [[ "${w}" == "${f}" ]] && return 0; done; return 1
}

if [[ "${1:-}" == "--list" ]]; then
  printf '%-9s %-52s %-12s %s\n' FAMILY SOURCE ARCH FORENSICS
  for t in "${TARGETS[@]}"; do IFS='|' read -r fam file _ arch vr <<<"${t}"
    printf '%-9s %-52s %-12s %s\n' "${fam}" "${file}" "${arch}" "$([[ -n "${vr}" ]] && echo yes || echo 'no (no upstream build)')"
  done
  exit 0
fi

[[ -d "${VR_BUNDLE}" ]] || die "${VR_BUNDLE} not found — run ../forensics-server/build-agent-bundle.sh first."
[[ $EUID -eq 0 ]] || warn "not running as root; rpm/tar ownership may be wrong in the output packages."

need curl "apt-get install curl"
need dpkg-deb "apt-get install dpkg-dev"
need fakeroot "apt-get install fakeroot"
need rpmbuild "apt-get install rpm"
need python3 "apt-get install python3"

mkdir -p "${CACHE}" "${DIST}"
# A partial build keeps the other families' entries: the Deploy tab reads this
# file to know which packages carry forensics.
if [[ ${#WANT[@]} -eq 0 ]]; then : > "${MANIFEST}"; else touch "${MANIFEST}"; fi
log "SocBlitz Agent ${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION} -> ${DIST}"

BUILT=0 SKIPPED=0
for t in "${TARGETS[@]}"; do
  IFS='|' read -r fam file urlpath arch vr <<<"${t}"
  wanted "${fam}" || continue
  src="${CACHE}/${file}"
  if ! fetch "${BASE_URL}/${urlpath}/${file}" "${src}" >/dev/null; then
    warn "could not download ${file} — skipped"; SKIPPED=$((SKIPPED+1)); continue
  fi
  log "=== ${fam} ${arch}"
  if "build_${fam}" "${src}" "${arch}" "${vr}"; then
    BUILT=$((BUILT+1))
  else
    warn "${fam} ${arch} failed — skipped"; SKIPPED=$((SKIPPED+1))
  fi
done

( cd "${DIST}" && sha256sum -- *.deb *.rpm *.exe *.msi *.ps1 *.xml *.pkg *.p5p *.tar.gz 2>/dev/null > SHA256SUMS ) || true
echo
log "Done: ${BUILT} package(s) built, ${SKIPPED} skipped."
cat "${MANIFEST}"
log "Output: ${DIST}"
