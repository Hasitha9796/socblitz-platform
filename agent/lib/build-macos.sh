#!/usr/bin/env bash
# Builds the SocBlitz Agent macOS installer (.pkg) from the official wazuh-agent
# flat component package, on Linux, using lib/xar.py.
#
# What changes: the receipt identifier in PackageInfo
# (com.socblitz.pkg.socblitz-agent), and - for both Intel and Apple Silicon,
# which Velociraptor publishes - the forensics client is added to the
# package's Scripts archive with a postinstall hook that ad-hoc signs it and
# runs `service install`. That copies it to /Library/Ossec/socblitz/socblitz-forensics
# and loads the launchd daemon com.socblitz.socblitz-forensics (both from its
# embedded config).
#
# What does NOT change: Payload and Bom - the /Library/Ossec tree the agent
# is installed from is bit-for-bit upstream, so the agent, its launchd unit
# and manager-driven upgrades behave exactly as upstream. Shipping the
# forensics client through Scripts (not Payload) is what makes that possible
# without Apple's Bom tooling.
#
# The output is unsigned: rebuilding invalidates Wazuh's Developer ID
# signature. `installer -pkg ... -target /` (CLI, MDM) accepts it as is;
# double-click installs need `productsign` with a SocBlitz Developer ID
# on a Mac - see README.md.
#
# build_macos <src .pkg> <arch (intel64|arm64)> <velociraptor arch or empty>
build_macos() {
  local src="$1" arch="$2" vrarch="${3:-}"
  need cpio "apt-get install cpio"
  local work; work="$(mktemp -d)"
  local flat="${work}/flat" scripts="${work}/scripts"
  local out="${DIST}/${SOCBLITZ_PKG_NAME}-${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}.${arch}.pkg"

  python3 "${HERE}/lib/xar.py" extract "${src}" "${flat}" || { rm -rf "${work}"; return 1; }
  for m in PackageInfo Bom Payload Scripts; do
    [[ -f "${flat}/${m}" ]] || { warn "unexpected pkg layout: no ${m}"; rm -rf "${work}"; return 1; }
  done

  # ---- PackageInfo: our receipt identity, everything else untouched -------
  python3 - "${flat}/PackageInfo" "${SOCBLITZ_PKG_NAME}" <<'PY'
import re, sys
path, pkg = sys.argv[1], sys.argv[2]
s = open(path).read()
s, n = re.subn(r'identifier="[^"]*"', f'identifier="com.socblitz.pkg.{pkg}"', s, count=1)
assert n == 1, "no identifier attribute in PackageInfo"
open(path, 'w').write(s)
PY

  # ---- Scripts: upstream pre/postinstall + forensics ----------------------
  mkdir -p "${scripts}"
  ( cd "${scripts}" && gzip -dc "${flat}/Scripts" | cpio -idm --quiet )
  local forensics=no bin
  if [[ -n "${vrarch}" ]]; then
    bin="$(velociraptor_for darwin "${vrarch}")"
    if [[ -n "${bin}" ]]; then
      install -m 0755 "${bin}" "${scripts}/socblitz-forensics"
      cat >> "${scripts}/postinstall" <<'HOOK'

# ---- SocBlitz Forensics (Velociraptor) endpoint service -------------------------
# Added by the SocBlitz Agent build. Failure here must not fail the agent install.
SOCBLITZ_SCRIPTS="$(cd "$(dirname "$0")" && pwd)"
if [ -f "${SOCBLITZ_SCRIPTS}/socblitz-forensics" ]; then
    mkdir -p /Library/Ossec/socblitz && chmod 0750 /Library/Ossec/socblitz
    chmod 0755 "${SOCBLITZ_SCRIPTS}/socblitz-forensics"
    # Embedding the config invalidated the upstream code signature and Apple
    # Silicon refuses to run unsigned arm64 binaries: ad-hoc sign unless a
    # real signature is already present.
    if ! /usr/bin/codesign -v "${SOCBLITZ_SCRIPTS}/socblitz-forensics" >/dev/null 2>&1; then
        /usr/bin/codesign --force -s - "${SOCBLITZ_SCRIPTS}/socblitz-forensics" >/dev/null 2>&1 || true
    fi
    # `service install` copies the binary to /Library/Ossec/socblitz/socblitz-forensics
    # and loads /Library/LaunchDaemons/com.socblitz.socblitz-forensics.plist
    # (install_path / service_name from its embedded config).
    if ! "${SOCBLITZ_SCRIPTS}/socblitz-forensics" service install >/dev/null 2>&1; then
        echo "SocBlitz: forensics service could not be installed; the agent is unaffected." >&2
    fi
fi
HOOK
      forensics=yes
    fi
  fi
  ( cd "${scripts}" && find . | LC_ALL=C sort | cpio -o -H odc --quiet --owner=0:0 | gzip -9n > "${flat}/Scripts" )
  rm -rf "${scripts}"

  python3 "${HERE}/lib/xar.py" create "${flat}" "${out}" || { rm -rf "${work}"; return 1; }
  python3 "${HERE}/lib/xar.py" verify "${out}" >/dev/null || die "rebuilt pkg failed verification: ${out}"
  rm -rf "${work}"
  record "${out}" "${forensics}"
}
