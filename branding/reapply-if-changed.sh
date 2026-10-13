#!/usr/bin/env bash
# Called by the apt hook on every dpkg run. Only re-applies SocBlitz
# branding when the installed wazuh-dashboard version differs from the
# last version we branded — keeps unrelated `apt` runs cheap and silent.
set -uo pipefail

STABLE_DIR="/opt/socblitz/branding"
STAMP="${STABLE_DIR}/.last-applied-version"

CURRENT_VERSION="$(dpkg-query -W -f='${Version}' wazuh-dashboard 2>/dev/null || true)"
[[ -z "${CURRENT_VERSION}" ]] && exit 0   # wazuh-dashboard isn't installed on this host

LAST_VERSION="$(cat "${STAMP}" 2>/dev/null || true)"

if [[ "${CURRENT_VERSION}" != "${LAST_VERSION}" ]]; then
  echo "[$(date -Is)] wazuh-dashboard version changed (${LAST_VERSION:-none} -> ${CURRENT_VERSION}), reapplying SocBlitz branding"
  "${STABLE_DIR}/apply-socblitz-branding.sh"
  echo "${CURRENT_VERSION}" > "${STAMP}"
fi
