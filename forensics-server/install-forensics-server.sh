#!/usr/bin/env bash
#
# Installs the Digital Forensics server that powers the SocBlitz "Forensics"
# dashboard app, on the same Ubuntu/Debian host as the Wazuh manager (or any
# host the dashboard can reach). Idempotent: re-running upgrades the binary
# to the pinned version and keeps the existing config, certificates, users
# and datastore.
#
# What it sets up:
#   /usr/local/bin/velociraptor                  pinned release binary
#   /etc/velociraptor/server.config.yaml         server config (self-signed CA,
#                                                frontend :8000 for endpoints,
#                                                GUI 127.0.0.1:8889, API 127.0.0.1:8001)
#   /etc/velociraptor/client.config.yaml         config every endpoint embeds
#   /etc/socblitz/forensics/api.config.yaml
#                                                mTLS API identity the dashboard
#                                                plugin reads (default path in
#                                                the plugin — no yml edit needed)
#   velociraptor_server.service                  systemd unit, via Digital Forensics's
#                                                own `debian server` package
#   GUI admin user "admin"                       password in /etc/velociraptor/admin-password
#
# Env overrides:
#   VELOCIRAPTOR_PUBLIC_HOST   DNS name / IP endpoints use to reach this server
#                              (default: this host's primary IP). Changing it
#                              later means re-running build-agent-bundle.sh.
#   VELOCIRAPTOR_FRONTEND_PORT default 8000
#   VELOCIRAPTOR_GUI_PORT      default 8889 (loopback only; put it behind nginx
#                              or an SSH tunnel to use the native GUI)
#   VELOCIRAPTOR_API_PORT      default 8001 (loopback only)
#   VELOCIRAPTOR_API_BIND      default 127.0.0.1 — set to 0.0.0.0 on a
#                              distributed install where the dashboard is on
#                              another host, and firewall it to that host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${SCRIPT_DIR}/velociraptor-version.env"

BIN="/usr/local/bin/velociraptor"
CONF_DIR="/etc/velociraptor"
SERVER_CONF="${CONF_DIR}/server.config.yaml"
CLIENT_CONF="${CONF_DIR}/client.config.yaml"
API_DIR="/etc/socblitz/forensics"
API_CONF="${API_DIR}/api.config.yaml"
DATASTORE="/var/lib/velociraptor"
LOG_DIR="/var/log/velociraptor"
PUBLIC_HOST="${VELOCIRAPTOR_PUBLIC_HOST:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
FRONTEND_PORT="${VELOCIRAPTOR_FRONTEND_PORT:-8000}"
GUI_PORT="${VELOCIRAPTOR_GUI_PORT:-8889}"
API_PORT="${VELOCIRAPTOR_API_PORT:-8001}"
API_BIND="${VELOCIRAPTOR_API_BIND:-127.0.0.1}"

log()  { echo "[socblitz-forensics] $*"; }
warn() { echo "[socblitz-forensics] WARNING: $*" >&2; }

if [[ $EUID -ne 0 ]]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi
if [[ -z "${PUBLIC_HOST}" ]]; then
  echo "Could not determine this host's IP — set VELOCIRAPTOR_PUBLIC_HOST." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 1. Binary (pinned release)
# ---------------------------------------------------------------------------
have="$("${BIN}" version 2>/dev/null | awk '/^version:/{print $2}' || true)"
if [[ "${have}" != "${VELOCIRAPTOR_VERSION}" ]]; then
  log "Downloading Digital Forensics v${VELOCIRAPTOR_VERSION} (have: ${have:-none})"
  url="https://github.com/Velocidex/velociraptor/releases/download/v${VELOCIRAPTOR_VERSION}/velociraptor-v${VELOCIRAPTOR_VERSION}-linux-amd64"
  tmp="$(mktemp)"
  curl -fsSL --retry 3 -o "${tmp}" "${url}"
  chmod 0755 "${tmp}"
  "${tmp}" version >/dev/null
  install -m 0755 "${tmp}" "${BIN}"
  rm -f "${tmp}"
else
  log "Digital Forensics v${VELOCIRAPTOR_VERSION} already installed."
fi

# ---------------------------------------------------------------------------
# 2. Server config — generated once, then left alone (it holds the CA that
#    every enrolled endpoint trusts; regenerating it orphans the fleet).
# ---------------------------------------------------------------------------
mkdir -p "${CONF_DIR}" "${API_DIR}"
chmod 0750 "${CONF_DIR}"
if [[ ! -f "${SERVER_CONF}" ]]; then
  log "Generating server config for ${PUBLIC_HOST} (frontend :${FRONTEND_PORT}, GUI 127.0.0.1:${GUI_PORT}, API ${API_BIND}:${API_PORT})"
  merge="$(cat <<JSON
{
  "Client": {
    "server_urls": ["https://${PUBLIC_HOST}:${FRONTEND_PORT}/"],
    "use_self_signed_ssl": true,
    "max_poll": 60,
    "nonce": "socblitz"
  },
  "Frontend": {
    "hostname": "${PUBLIC_HOST}",
    "bind_address": "0.0.0.0",
    "bind_port": ${FRONTEND_PORT}
  },
  "GUI": {
    "bind_address": "127.0.0.1",
    "bind_port": ${GUI_PORT},
    "public_url": "https://${PUBLIC_HOST}:${GUI_PORT}/app/index.html",
    "use_plain_http": false
  },
  "API": {
    "bind_address": "${API_BIND}",
    "bind_port": ${API_PORT}
  },
  "Datastore": {
    "implementation": "FileBaseDataStore",
    "location": "${DATASTORE}",
    "filestore_directory": "${DATASTORE}"
  },
  "Logging": {
    "output_directory": "${LOG_DIR}",
    "separate_logs_per_component": true,
    "rotation_time": 604800,
    "max_age": 31536000
  },
  "defaults": {
    "hunt_expiry_hours": 168,
    "notebook_cell_timeout_min": 10
  }
}
JSON
)"
  "${BIN}" config generate --merge "${merge}" > "${SERVER_CONF}.tmp"
  mv "${SERVER_CONF}.tmp" "${SERVER_CONF}"
  chmod 0640 "${SERVER_CONF}"
else
  log "Keeping existing ${SERVER_CONF}"
fi

# The client config is derived from the server config, so it's always
# regenerated — cheap, and it picks up a changed server_urls if you edited
# the server config by hand.
"${BIN}" --config "${SERVER_CONF}" config client > "${CLIENT_CONF}.tmp"
mv "${CLIENT_CONF}.tmp" "${CLIENT_CONF}"
chmod 0644 "${CLIENT_CONF}"

# ---------------------------------------------------------------------------
# 3. Install as a service through Digital Forensics's own .deb (creates the
#    `velociraptor` user, the datastore, the systemd unit, log rotation).
# ---------------------------------------------------------------------------
tmpd="$(mktemp -d)"
log "Building the velociraptor_server package"
( cd "${tmpd}" && "${BIN}" --config "${SERVER_CONF}" debian server --binary "${BIN}" --output "${tmpd}" >/dev/null )
deb="$(ls "${tmpd}"/velociraptor*server*.deb | head -1)"
DEBIAN_FRONTEND=noninteractive dpkg -i "${deb}" >/dev/null
rm -rf "${tmpd}"
mkdir -p "${DATASTORE}" "${LOG_DIR}"
chown -R velociraptor:velociraptor "${DATASTORE}" "${LOG_DIR}" 2>/dev/null || true
chgrp velociraptor "${SERVER_CONF}" 2>/dev/null || true
systemctl enable --now velociraptor_server >/dev/null 2>&1 || systemctl restart velociraptor_server

# ---------------------------------------------------------------------------
# 4. GUI admin user (first run only) — Basic auth, password kept root-only.
# ---------------------------------------------------------------------------
# Once the package has created the `velociraptor` user, the binary refuses
# to touch the datastore as anyone else — so datastore-backed commands run
# as that user from here on.
vr() { sudo -u velociraptor "${BIN}" --config "${SERVER_CONF}" "$@"; }

PW_FILE="${CONF_DIR}/admin-password"
if [[ ! -f "${PW_FILE}" ]]; then
  # (cut, not head: head closing the pipe early trips pipefail with SIGPIPE)
  pw="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-24)"
  vr user add --role administrator admin "${pw}" >/dev/null
  (umask 077 && printf '%s\n' "${pw}" > "${PW_FILE}")
  log "Created GUI user 'admin' — password saved to ${PW_FILE}"
fi

# ---------------------------------------------------------------------------
# 5. API identity for the dashboard plugin (mTLS client cert, administrator
#    role so it can collect, hunt, label and quarantine).
# ---------------------------------------------------------------------------
if [[ ! -f "${API_CONF}" ]]; then
  log "Creating API client config for the dashboard at ${API_CONF}"
  tmpf="$(mktemp -p /tmp socblitz-api.XXXXXX)"
  chown velociraptor "${tmpf}"
  vr config api_client --name socblitz-dashboard --role administrator "${tmpf}" >/dev/null
  install -m 0640 "${tmpf}" "${API_CONF}"
  rm -f "${tmpf}"
fi
# The dashboard process must be able to read it; nobody else needs to.
if id wazuh-dashboard >/dev/null 2>&1; then
  chown root:wazuh-dashboard "${API_CONF}"
else
  warn "wazuh-dashboard user not on this host — copy ${API_CONF} to the dashboard host (see README, distributed install)."
fi
chmod 0640 "${API_CONF}"

# ---------------------------------------------------------------------------
# 6. Firewall: endpoints need the frontend port.
# ---------------------------------------------------------------------------
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "^Status: active"; then
  ufw allow "${FRONTEND_PORT}/tcp" comment "Digital Forensics endpoints" >/dev/null || true
  log "ufw: allowed ${FRONTEND_PORT}/tcp"
fi

# ---------------------------------------------------------------------------
# 7. Smoke test through the same API path the plugin uses.
# ---------------------------------------------------------------------------
sleep 2
if "${BIN}" --api_config "${API_CONF}" query 'SELECT version() AS v FROM scope()' 2>/dev/null | grep -q '"v"'; then
  log "API check OK — the dashboard can talk to Digital Forensics."
else
  warn "API check failed; the service may still be starting. Check: systemctl status velociraptor_server"
fi

# Reload the dashboard plugin's connection if the dashboard is here.
if systemctl is-active wazuh-dashboard >/dev/null 2>&1; then
  systemctl restart wazuh-dashboard || warn "could not restart wazuh-dashboard — restart it manually."
fi

echo
log "Done."
log "  Endpoint enrolment URL : https://${PUBLIC_HOST}:${FRONTEND_PORT}/"
log "  Native GUI (loopback)  : https://127.0.0.1:${GUI_PORT}/  user admin, password in ${PW_FILE}"
log "  Next: sudo ${SCRIPT_DIR}/build-agent-bundle.sh   # endpoint binaries with this server's config embedded"
