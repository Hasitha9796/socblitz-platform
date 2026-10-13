#!/usr/bin/env bash
#
# Installs the SocBlitz detection tuning pack on a Wazuh server (manager)
# node. Idempotent - re-run after editing socblitz-tuning.xml or the lists.
#
#   1. every *-tuning.xml here -> /var/ossec/etc/rules/  (etc/rules is a rule_dir)
#      every *-decoders.xml   -> /var/ossec/etc/decoders/ (etc/decoders likewise)
#   2. lists/*         -> /var/ossec/etc/lists/      (CDB sources; the manager
#                                                     compiles the .cdb itself)
#   3. registers each list in the <ruleset> block of ossec.conf if missing
#   4. validates everything with `wazuh-analysisd -t`; on failure the previous
#      rule file is restored and the manager is NOT restarted
#   5. restarts wazuh-manager
#
# Everything lands under /var/ossec/etc, which the wazuh-manager package
# preserves on upgrade, so this is a one-time step per server node.
#
# Usage:  sudo ./apply-tuning.sh [--no-restart]

set -uo pipefail

OSSEC="/var/ossec"
CONF="${OSSEC}/etc/ossec.conf"
RULES_DIR="${OSSEC}/etc/rules"
DECODERS_DIR="${OSSEC}/etc/decoders"
LISTS_DST="${OSSEC}/etc/lists"
RESTART=1
[[ "${1:-}" == "--no-restart" ]] && RESTART=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
log()  { echo "[socblitz-tuning] $*"; }
warn() { echo "[socblitz-tuning] WARNING: $*" >&2; }
die()  { echo "[socblitz-tuning] ERROR: $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run this as root (sudo)."
[[ -x "${OSSEC}/bin/wazuh-analysisd" ]] || die "${OSSEC}/bin/wazuh-analysisd not found - this is not a Wazuh server node."

# 1. Rules (keep previous copies so a bad edit can be rolled back below)
shopt -s nullglob
RULE_FILES=()
for src in "${SCRIPT_DIR}"/*-decoders.xml; do
  dst="${DECODERS_DIR}/$(basename "${src}")"
  [[ -f "${dst}" ]] && cp -a "${dst}" "${dst}.prev"
  install -o wazuh -g wazuh -m 0660 "${src}" "${dst}"
  RULE_FILES+=("${dst}")
  log "Installed ${dst}"
done
for src in "${SCRIPT_DIR}"/*-tuning.xml; do
  dst="${RULES_DIR}/$(basename "${src}")"
  [[ -f "${dst}" ]] && cp -a "${dst}" "${dst}.prev"
  install -o wazuh -g wazuh -m 0660 "${src}" "${dst}"
  RULE_FILES+=("${dst}")
  log "Installed ${dst}"
done

# 2 + 3. Lists: copy, and make sure ossec.conf loads each one
[[ -f "${CONF}.socblitz-tuning.bak" ]] || cp -a "${CONF}" "${CONF}.socblitz-tuning.bak"
for src in "${SCRIPT_DIR}"/lists/*; do
  name="$(basename "${src}")"
  [[ "${name}" == *.cdb ]] && continue
  install -o wazuh -g wazuh -m 0660 "${src}" "${LISTS_DST}/${name}"
  entry="etc/lists/${name}"
  if ! grep -q "<list>${entry}</list>" "${CONF}"; then
    # Append inside the <ruleset> block, right before its closing tag.
    sed -i "0,/^\(\s*\)<\/ruleset>/s||\1  <list>${entry}</list>\n\1</ruleset>|" "${CONF}"
    log "Registered ${entry} in ${CONF}"
  fi
  log "Installed list ${LISTS_DST}/${name}"
done

# 4. Validate before touching the running service
if ! "${OSSEC}/bin/wazuh-analysisd" -t >/dev/null 2>&1; then
  warn "wazuh-analysisd rejects the new ruleset:"
  "${OSSEC}/bin/wazuh-analysisd" -t 2>&1 | grep -iE "error|critical" | head -5 >&2
  for dst in "${RULE_FILES[@]}"; do
    if [[ -f "${dst}.prev" ]]; then
      cp -f "${dst}.prev" "${dst}"; warn "restored the previous ${dst}"
    else
      rm -f "${dst}"; warn "removed ${dst}"
    fi
  done
  die "Not restarting wazuh-manager. Fix the rule file and re-run."
fi
for dst in "${RULE_FILES[@]}"; do rm -f "${dst}.prev"; done
log "Ruleset validated."

# 5. Restart
if [[ ${RESTART} -eq 1 ]]; then
  log "Restarting wazuh-manager"
  systemctl restart wazuh-manager || die "wazuh-manager failed to restart - check ${OSSEC}/logs/ossec.log"
  sleep 5
  systemctl is-active --quiet wazuh-manager && log "wazuh-manager is running." || die "wazuh-manager is not active after restart."
fi
log "Done."
