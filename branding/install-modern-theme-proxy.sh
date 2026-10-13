#!/usr/bin/env bash
#
# Sets up the nginx proxy that fronts the Wazuh dashboard and injects the
# SocBlitz modern theme CSS. Run this AFTER apply-socblitz-branding.sh,
# on the dashboard host.
#
# This does not modify any wazuh-dashboard file, so — unlike the logo/asset
# branding — it never needs to be re-applied after a Wazuh upgrade.

set -euo pipefail

STABLE_DIR="/opt/socblitz/branding"
DASHBOARD_CONF="/etc/wazuh-dashboard/opensearch_dashboards.yml"
INTERNAL_PORT="5602"

log()  { echo "[socblitz-theme-proxy] $*"; }
warn() { echo "[socblitz-theme-proxy] WARNING: $*" >&2; }

if [[ $EUID -ne 0 ]]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${SCRIPT_DIR}" != "${STABLE_DIR}" ]]; then
  mkdir -p "${STABLE_DIR}"
  cp -a "${SCRIPT_DIR}/." "${STABLE_DIR}/" 2>/dev/null || true
fi

log "Installing nginx"
apt-get update -y
apt-get install -y nginx

log "Moving the Wazuh dashboard to loopback:${INTERNAL_PORT} so nginx can take the public port"
if [[ -f "${DASHBOARD_CONF}" ]]; then
  cp -n "${DASHBOARD_CONF}" "${DASHBOARD_CONF}.socblitz.bak" 2>/dev/null || true
  if grep -qE '^\s*server\.host:' "${DASHBOARD_CONF}"; then
    sed -i -E 's/^\s*server\.host:.*/server.host: "127.0.0.1"/' "${DASHBOARD_CONF}"
  else
    echo 'server.host: "127.0.0.1"' >> "${DASHBOARD_CONF}"
  fi
  if grep -qE '^\s*server\.port:' "${DASHBOARD_CONF}"; then
    sed -i -E "s/^\s*server\.port:.*/server.port: ${INTERNAL_PORT}/" "${DASHBOARD_CONF}"
  else
    echo "server.port: ${INTERNAL_PORT}" >> "${DASHBOARD_CONF}"
  fi
  systemctl restart wazuh-dashboard
else
  warn "${DASHBOARD_CONF} not found — set server.host/server.port manually, then re-run."
  exit 1
fi

log "Generating a self-signed cert (replace with a real one for internet-facing use)"
mkdir -p /etc/nginx/ssl
if [[ ! -f /etc/nginx/ssl/socblitz-dashboard.crt ]]; then
  openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
    -keyout /etc/nginx/ssl/socblitz-dashboard.key \
    -out /etc/nginx/ssl/socblitz-dashboard.crt \
    -subj "/CN=socblitz-dashboard"
fi

log "Installing nginx site config"
cp -f "${STABLE_DIR}/nginx/socblitz-dashboard.conf" /etc/nginx/sites-available/socblitz-dashboard
ln -sf /etc/nginx/sites-available/socblitz-dashboard /etc/nginx/sites-enabled/socblitz-dashboard
rm -f /etc/nginx/sites-enabled/default

nginx -t
systemctl reload nginx

log "Done. Dashboard is now served through nginx on :443 with the SocBlitz theme injected."
log "Theme file: ${STABLE_DIR}/assets/socblitz-theme.css — edit it any time, no restart needed."
