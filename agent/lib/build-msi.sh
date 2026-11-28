#!/usr/bin/env bash
# Builds the SocBlitz Agent Windows installer from the official wazuh-agent MSI.
#
# The heavy lifting is lib/msi_rebrand.py (see its header for exactly which
# tables change). The CAB with the agent binaries is never opened, so the
# installed tree, the WazuhSvc service and manager-driven upgrades behave
# exactly as upstream. The forensics client rides along as a Binary-table
# custom action - both the 64-bit and the 32-bit build, chosen at install
# time - which is why this MSI is ~130 MB larger than the stock one.
#
# Sysmon is NOT bundled: the Sysinternals licence forbids redistributing it, so
# the MSI carries only payload/sysmon/install-sysmon.ps1 and our config, and the
# endpoint downloads Sysmon from Microsoft at install time. See README.md.
#
# The output is NOT Authenticode-signed (rebuilding invalidates Wazuh's
# signature). Set SOCBLITZ_CODESIGN_PFX (+ SOCBLITZ_CODESIGN_PASS) and install
# osslsigncode to sign here, or sign on Windows with signtool before
# distribution - see README.md.
#
# build_windows <src .msi> <arch> <velociraptor arch or empty>
build_windows() {
  local src="$1" arch="$2" vrarch="${3:-}"
  need msiinfo "apt-get install msitools"
  need msibuild "apt-get install msitools"
  python3 -c 'import PIL' 2>/dev/null || die "python3-pil is required for the installer artwork (apt-get install python3-pil)"

  local work; work="$(mktemp -d)"
  # msi_rebrand.py derives the ProductCode from this, so a Windows-only revision
  # still produces a new product that upgrades the previous build.
  local SOCBLITZ_PKG_REVISION="${SOCBLITZ_WIN_PKG_REVISION:-${SOCBLITZ_PKG_REVISION}}"
  export SOCBLITZ_PKG_REVISION
  local out="${DIST}/${SOCBLITZ_PKG_NAME}-${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}.msi"

  python3 "${HERE}/lib/installer_art.py" "${HERE}/../branding/assets" "${work}/art" "${SOCBLITZ_NAME}" "${SOCBLITZ_VENDOR}"

  local args=() exe64 exe32
  if [[ -n "${vrarch}" ]]; then
    exe64="$(velociraptor_for windows x86_64)"
    exe32="$(velociraptor_for windows i386)"
    [[ -n "${exe64}" ]] && args+=(--exe64 "${exe64}")
    [[ -n "${exe32}" ]] && args+=(--exe32 "${exe32}")
  fi

  python3 "${HERE}/lib/sysmon_ca.py" "${PAYLOAD_DIR}/sysmon/install-sysmon.ps1" \
    "${PAYLOAD_DIR}/sysmon/socblitz-sysmon-config.xml" "${work}/sysmon-ca.js"
  args+=(--sysmon-ca "${work}/sysmon-ca.js")

  local forensics
  forensics="$(python3 "${HERE}/lib/msi_rebrand.py" "${src}" "${out}" --work "${work}" --art "${work}/art" "${args[@]}")" \
    || { rm -rf "${work}"; return 1; }
  forensics="${forensics#forensics=}"

  # sanity: the database must still open and carry our identity
  msiinfo export "${out}" Property | tr -d '\r' | grep -q "^ProductName	${SOCBLITZ_NAME}$" || die "MSI rebrand did not stick: ${out}"

  if [[ -n "${SOCBLITZ_CODESIGN_PFX:-}" ]] && command -v osslsigncode >/dev/null 2>&1; then
    osslsigncode sign -pkcs12 "${SOCBLITZ_CODESIGN_PFX}" ${SOCBLITZ_CODESIGN_PASS:+-pass "${SOCBLITZ_CODESIGN_PASS}"} \
      -n "${SOCBLITZ_NAME}" -i "${SOCBLITZ_URL}" -h sha256 -t http://timestamp.digicert.com \
      -in "${out}" -out "${out}.signed" >/dev/null && mv -f "${out}.signed" "${out}" \
      || warn "code signing failed; shipping ${out} unsigned"
  fi

  rm -rf "${work}"

  # Only one MSI is offered: a superseded revision must not stay in the Deploy tab.
  local old
  for old in "${DIST}"/"${SOCBLITZ_PKG_NAME}"-*.msi; do
    [[ "${old}" == "${out}" ]] && continue
    rm -f "${old}"
    sed -i "\|^$(basename "${old}") |d" "${MANIFEST}"
  done
  # For hosts that already run an agent and don't need the full MSI upgrade.
  install -m 0644 "${PAYLOAD_DIR}/sysmon/install-sysmon.ps1" "${PAYLOAD_DIR}/sysmon/socblitz-sysmon-config.xml" "${DIST}/"

  record "${out}" "${forensics}"
}
