#!/usr/bin/env bash
#
# Wazuh 4.14.x — single-node (all-in-one) install on Ubuntu/Debian.
# Installs the Wazuh indexer + server + dashboard using Wazuh's own official
# assisted installer (NOT Docker), then applies SocBlitz dashboard branding.
#
# Reference: https://documentation.wazuh.com/current/installation-guide/wazuh-dashboard/index.html
#            https://documentation.wazuh.com/current/quickstart.html
#
# Run as root on the single Ubuntu/Debian host that will hold all three
# components. Re-running is safe for the branding step; re-running the
# `wazuh-install.sh -a` step against an existing install is NOT — only do
# that on a fresh host.

set -euo pipefail

WAZUH_MINOR="4.14"                 # bump when you deliberately move to a new Wazuh minor
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BRANDING_DIR="$(cd "${SCRIPT_DIR}/../branding" && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi

echo "== [1/5] Installing dependencies =="
apt-get update -y
apt-get install -y curl apt-transport-https gnupg lsb-release tar python3

echo "== [2/5] Running the official Wazuh installation assistant (all-in-one) =="
WORKDIR="/root/wazuh-install-$(date +%Y%m%d%H%M%S)"
mkdir -p "${WORKDIR}"
cd "${WORKDIR}"

curl -sO "https://packages.wazuh.com/${WAZUH_MINOR}/wazuh-install.sh"
bash wazuh-install.sh -a
# -a = assisted, single-node "all-in-one" deployment: indexer + server + dashboard
# on this host, with self-signed certs generated and installed automatically.

echo
echo "Stock Wazuh install finished. Credentials are in:"
echo "  ${WORKDIR}/wazuh-install-files.tar"
echo "  (tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt)"
echo

read -rp "Disable the Wazuh apt repo now to prevent accidental version drift on 'apt upgrade'? [Y/n] " ans
if [[ "${ans:-Y}" =~ ^[Yy]$ ]]; then
  sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list || true
  apt-get update -y
  echo "Wazuh repo disabled. Re-enable it deliberately when you want to upgrade."
fi

# The installer generated the indexer admin password; the next two steps talk
# to the indexer/dashboard API with it so they don't have to ask.
ADMIN_PASSWORD="$( { tar -O -xf "${WORKDIR}/wazuh-install-files.tar" wazuh-install-files/wazuh-passwords.txt 2>/dev/null \
  | awk "/indexer_username: 'admin'/{getline; print}" | sed -E "s/.*indexer_password: '(.*)'/\1/"; } || true)"
if [[ -z "${ADMIN_PASSWORD}" ]]; then
  echo "Could not read the admin password from wazuh-install-files.tar — the next steps will prompt for it." >&2
fi

echo "== [3/5] Alerts index: name, shards, replicas =="
# Asks for the index name prefix (alerts go to <prefix>-alerts-4.x-YYYY.MM.dd
# instead of wazuh-alerts-4.x-...), primary shard count and replica count,
# then wires Filebeat, the index template and the dashboard's default index
# pattern to it. See configure-alerts-index.sh for exactly what it touches.
INDEXER_PASSWORD="${ADMIN_PASSWORD}" bash "${SCRIPT_DIR}/configure-alerts-index.sh"

echo "== [4/5] Detection tuning: rules, lists + manager-level GeoIP enrichment =="
# Every ../tuning/*-tuning.xml pack (Linux/SSH, Windows, FortiGate, monitor,
# noise re-levels, Workflows 100400-100422, AI Analyst 100500-100511,
# GeoIP 100600-100699, UEBA 100700-100719, patch 100800-100819) and the CDB
# lists. install-geoip.sh also wires the custom-geoip integration (maxminddb,
# GeoLite2 DBs from the indexer package, ossec.conf block) that the GeoIP
# rules and the UEBA geo signals depend on, then runs apply-tuning.sh itself.
# See ../tuning/README.md for the noise-vs-signal strategy.
if ! bash "${SCRIPT_DIR}/../tuning/geoip/install-geoip.sh"; then
  echo "GeoIP enrichment could not be installed (see above) — installing the rules without it." >&2
  echo "Fix the cause and re-run: sudo ${SCRIPT_DIR}/../tuning/geoip/install-geoip.sh" >&2
  bash "${SCRIPT_DIR}/../tuning/apply-tuning.sh"
fi

# Workflows (socblitzWorkflow): the API only accepts active-response commands that
# ossec.conf registers, so the playbooks' block-IP / disable-account actions
# need these timed AR blocks. They hang off a never-matching rule, so nothing
# fires on its own. Validates the config and restarts the manager.
if ! bash "${SCRIPT_DIR}/../tuning/workflow/install-workflow-ar.sh"; then
  echo "Workflow active responses not registered (see above). Re-run: sudo ${SCRIPT_DIR}/../tuning/workflow/install-workflow-ar.sh" >&2
fi

# Index-time noise filter: keeps the per-attempt atoms (5710, 60122, ...) that
# feed correlation and GeoIP out of the dashboard. Detection is unaffected;
# only those low-level alert copies are not indexed.
read -rp "Drop high-volume per-attempt alerts at index time (tuning/index-filter)? [Y/n] " ansf
if [[ "${ansf:-Y}" =~ ^[Yy]$ ]]; then
  bash "${SCRIPT_DIR}/../tuning/index-filter/apply-index-filter.sh" \
    || echo "Index filter not applied (see above). Re-run: sudo ${SCRIPT_DIR}/../tuning/index-filter/apply-index-filter.sh" >&2
fi

echo "== [5/5] Applying SocBlitz dashboard branding + bundled plugins =="
# Also installs and brands ../plugins/*.zip (case management, Digital
# Forensics, SocBlitz agents, UEBA, patch, SOC overview, Workflows, AI Analyst),
# grants kibanaserver read on the custom alerts index for UEBA, and makes the
# SOC overview the landing page — see plugins/README.md
WAZUH_DASHBOARD_USER=admin WAZUH_DASHBOARD_PASSWORD="${ADMIN_PASSWORD}" \
  bash "${BRANDING_DIR}/apply-socblitz-branding.sh"

read -rp "Also install the modern-theme nginx proxy (rounded cards, dark/blue redesign)? [Y/n] " ans2
if [[ "${ans2:-Y}" =~ ^[Yy]$ ]]; then
  bash "${BRANDING_DIR}/install-modern-theme-proxy.sh"
fi

# Digital Forensics: the socblitzForensics plugin was installed above; it needs a
# Digital Forensics server to talk to. Endpoints connect to it on :8000.
read -rp "Install the Digital Forensics server for the SocBlitz Digital Forensics app on this host? [Y/n] " ans3
if [[ "${ans3:-Y}" =~ ^[Yy]$ ]]; then
  bash "${SCRIPT_DIR}/../forensics-server/install-forensics-server.sh"
  echo "Endpoint clients: sudo ${SCRIPT_DIR}/../forensics-server/build-agent-bundle.sh  (see forensics-server/README.md)"
fi

# AI Analyst: ships disabled. Asks for an Anthropic API key (blank = skip),
# tests it, and switches the analyst on in shadow mode (decisions recorded,
# nothing closed or emailed) — ANALYST_MODE=active / ANALYST_MODEL to change.
WAZUH_DASHBOARD_USER=admin WAZUH_DASHBOARD_PASSWORD="${ADMIN_PASSWORD}" \
  bash "${SCRIPT_DIR}/configure-ai-analyst.sh" \
  || echo "AI Analyst not configured (see above). Re-run: sudo ${SCRIPT_DIR}/configure-ai-analyst.sh, or use AI Analyst > Settings." >&2

echo
echo "Done. Dashboard: https://<this-host-ip>  (SocBlitz branding applied)"
echo "AI Analyst: map agents to clients in AI Analyst > Clients and set SMTP in"
echo "Case Management > Settings before switching it from shadow to active."
echo "The apt hook installed by the branding step will re-apply branding"
echo "automatically the next time you deliberately upgrade wazuh-dashboard."
