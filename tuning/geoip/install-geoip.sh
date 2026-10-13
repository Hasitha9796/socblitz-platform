#!/usr/bin/env bash
#
# Installs manager-level GeoIP enrichment on a Wazuh 4.x server node, so rules
# can match on the country/city/ASN of an alert's source IP (something stock
# Wazuh 4.x only does in the indexer, after the rules have run).
#
#   1. python module `maxminddb` into the Wazuh framework python
#   2. GeoLite2 City + ASN databases -> /var/ossec/etc/geoip/
#      (copied from the wazuh-indexer package on this host when present,
#       otherwise pass --city <file|url> --asn <file|url>)
#   3. custom-geoip{,.py} -> /var/ossec/integrations/
#   4. <integration> block in ossec.conf (once)
#   5. ../apply-tuning.sh  -> rules (socblitz-geoip-tuning.xml) + country lists,
#      validation and manager restart
#
# Idempotent - re-run to refresh the databases or after editing the script.
#
# Usage:  sudo ./install-geoip.sh [--city <file|url>] [--asn <file|url>] [--no-restart]

set -uo pipefail

OSSEC="/var/ossec"
CONF="${OSSEC}/etc/ossec.conf"
GEO_DIR="${OSSEC}/etc/geoip"
PY="${OSSEC}/framework/python/bin/python3"
INDEXER_GEO="/usr/share/wazuh-indexer/modules/ingest-geoip"
CITY_SRC="" ASN_SRC="" APPLY_ARGS=()
# Alerts in these groups are handed to the integration. Keep it to groups that
# carry a remote IP: every match forks a python process (~100 ms).
GROUPS_FILTER="authentication_success,authentication_failed,authentication_failures,invalid_login,win_authentication_failed,login_denied,sshd,pam,vpn,web,attack,ids,recon,firewall,fortigate,office365,aws,gcp,azure,okta,github"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
log()  { echo "[socblitz-geoip] $*"; }
warn() { echo "[socblitz-geoip] WARNING: $*" >&2; }
die()  { echo "[socblitz-geoip] ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --city) CITY_SRC="$2"; shift 2 ;;
    --asn)  ASN_SRC="$2";  shift 2 ;;
    --no-restart) APPLY_ARGS+=("--no-restart"); shift ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "Run this as root (sudo)."
[[ -x "${OSSEC}/bin/wazuh-analysisd" ]] || die "${OSSEC}/bin/wazuh-analysisd not found - this is not a Wazuh server node."
[[ -x "${PY}" ]] || die "${PY} not found."

# 1. maxminddb reader (pure-python wheel; survives as long as the framework
#    python does - a wazuh-manager package upgrade may drop it, re-run then).
if ! "${PY}" -c 'import maxminddb' 2>/dev/null; then
  log "Installing python module maxminddb"
  "${PY}" -m pip install --quiet --no-cache-dir maxminddb || die "pip install maxminddb failed (no internet? download the wheel and: ${PY} -m pip install <wheel>)"
fi

# 2. Databases
install -d -o root -g wazuh -m 0750 "${GEO_DIR}"
# per-account baseline written by the script (runs as wazuh)
install -d -o wazuh -g wazuh -m 0750 "${GEO_DIR}/state"
fetch_db() { # <name> <source|empty> -> ${GEO_DIR}/<name>
  local name="$1" src="$2" dst="${GEO_DIR}/$1" tmp
  [[ -z "${src}" && -r "${INDEXER_GEO}/${name}" ]] && src="${INDEXER_GEO}/${name}"
  if [[ -z "${src}" ]]; then
    [[ -f "${dst}" ]] && { log "Keeping existing ${dst}"; return 0; }
    warn "No source for ${name}: not on this host under ${INDEXER_GEO} - pass --city/--asn <file|url>"
    return 1
  fi
  tmp="$(mktemp "${GEO_DIR}/.${name}.XXXX")"
  if [[ "${src}" == http://* || "${src}" == https://* ]]; then
    curl -fsSL "${src}" -o "${tmp}" || { rm -f "${tmp}"; die "download of ${src} failed"; }
    if [[ "${src}" == *.gz ]]; then gunzip -c "${tmp}" > "${tmp}.mmdb" && mv "${tmp}.mmdb" "${tmp}"; fi
  else
    cp "${src}" "${tmp}" || { rm -f "${tmp}"; die "cannot read ${src}"; }
  fi
  if cmp -s "${tmp}" "${dst}" 2>/dev/null; then rm -f "${tmp}"; log "${name} unchanged"; return 0; fi
  chown root:wazuh "${tmp}" && chmod 0640 "${tmp}" && mv -f "${tmp}" "${dst}"
  log "Installed ${dst} (from ${src})"
}
fetch_db "GeoLite2-City.mmdb" "${CITY_SRC}" || die "GeoLite2-City.mmdb is required."
fetch_db "GeoLite2-ASN.mmdb" "${ASN_SRC}" || warn "continuing without ASN data (as.* fields will be absent)"
"${PY}" - "${GEO_DIR}/GeoLite2-City.mmdb" <<'PYCHK' || die "the City database does not open with maxminddb"
import sys, maxminddb
r = maxminddb.open_database(sys.argv[1]); m = r.metadata()
print(f"[socblitz-geoip] City DB ok: {m.database_type} built {m.build_epoch}")
PYCHK

# 3. Integration scripts
for f in custom-geoip custom-geoip.py; do
  install -o root -g wazuh -m 0750 "${SCRIPT_DIR}/${f}" "${OSSEC}/integrations/${f}"
  log "Installed ${OSSEC}/integrations/${f}"
done

# 4. ossec.conf
[[ -f "${CONF}.socblitz-geoip.bak" ]] || cp -a "${CONF}" "${CONF}.socblitz-geoip.bak"
if grep -q "<name>custom-geoip</name>" "${CONF}"; then
  log "custom-geoip integration already configured in ${CONF}"
else
  cat >> "${CONF}" <<XML

<ossec_config>
  <!-- SocBlitz GeoIP enrichment (tuning/geoip/) -->
  <integration>
    <name>custom-geoip</name>
    <group>${GROUPS_FILTER}</group>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
XML
  log "Registered custom-geoip integration in ${CONF}"
fi

# 5. Rules + lists + validate + restart
exec "${SCRIPT_DIR}/../apply-tuning.sh" ${APPLY_ARGS[@]+"${APPLY_ARGS[@]}"}
