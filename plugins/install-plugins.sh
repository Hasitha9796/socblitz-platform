#!/usr/bin/env bash
#
# Installs every OpenSearch Dashboards plugin zip in this folder into the
# Wazuh dashboard and applies SocBlitz branding to it. Idempotent: a
# plugin already installed at the same version is left alone, an older
# version is replaced.
#
# Called by ../install/01-single-node-ubuntu.sh on first install and by
# ../branding/apply-socblitz-branding.sh (and therefore the apt hook)
# after every wazuh-dashboard upgrade. Can also be run by hand:
#
#   sudo ./install-plugins.sh              # install/upgrade + restart dashboard
#   sudo ./install-plugins.sh --no-restart # caller restarts the dashboard itself
#
# Version safety: an OSD plugin only loads if its opensearchDashboardsVersion
# EXACTLY matches the dashboard, and a mismatched plugin stops the whole
# dashboard from starting. So after a wazuh-dashboard upgrade this script
# refuses to install a zip built for another version — and REMOVES an
# already-installed copy that no longer matches — leaving the dashboard
# bootable and a loud warning in the log. Drop a zip rebuilt for the new
# version into this folder and re-run.
#
# Branding: the zips are stock upstream builds that say "Wazuh" in places.
# Text the browser sees is renamed by the nginx proxy at serve time, but
# text the plugin's SERVER sends out (notification emails, Slack/Teams/
# webhook payloads, SMTP headers, auto-generated case descriptions) never
# passes through nginx, so the installed server-side files are patched here
# with the same boundary-safe rules. The UI bundles are patched too so the
# plugin is branded even when reached without the proxy.

set -uo pipefail

OSD_ROOT="/usr/share/wazuh-dashboard"
PLUGIN_CLI="${OSD_ROOT}/bin/opensearch-dashboards-plugin"
PLUGIN_ROOT="${OSD_ROOT}/plugins"
BRAND="SocBlitz"
RESTART=1
[[ "${1:-}" == "--no-restart" ]] && RESTART=0

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
log()  { echo "[socblitz-plugins] $*"; }
warn() { echo "[socblitz-plugins] WARNING: $*" >&2; }

if [[ $EUID -ne 0 ]]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi
if [[ ! -x "${PLUGIN_CLI}" ]]; then
  warn "${PLUGIN_CLI} not found — is wazuh-dashboard installed on this host? Skipping plugins."
  exit 0
fi

OSD_VERSION="$(python3 -c "import json;print(json.load(open('${OSD_ROOT}/package.json'))['version'])" 2>/dev/null || true)"
if [[ -z "${OSD_VERSION}" ]]; then
  warn "Could not read the dashboard version from ${OSD_ROOT}/package.json — skipping plugins."
  exit 0
fi

# zip_manifest <zip> <field>: read a field from the plugin manifest inside a zip
zip_manifest() {
  python3 - "$1" "$2" <<'EOF'
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
name = next(n for n in z.namelist() if n.endswith('/opensearch_dashboards.json'))
print(json.load(z.open(name)).get(sys.argv[2], ''))
EOF
}

installed_version() {
  python3 -c "import json;print(json.load(open('${PLUGIN_ROOT}/$1/opensearch_dashboards.json'))['version'])" 2>/dev/null || true
}

# brand_plugin_files <plugin id>: rename the visible product name inside the
# installed plugin. Same rules as the nginx proxy (see
# ../branding/nginx/socblitz-dashboard.conf): only a standalone,
# capitalised "Wazuh" bounded by space/quote/bracket is touched; identifiers
# (WazuhCaseManagementPlugin), ids (wazuhCaseManagement) and index names
# (wazuh-case-management-*) are not. The Wazuh-blue accent hardcoded in the
# server-rendered email / HTML-export templates is swapped for SocBlitz
# blue too; the in-app UI is re-skinned by the theme CSS instead.
brand_plugin_files() {
  local dir="${PLUGIN_ROOT}/$1"
  local expr
  expr=$(cat <<EOF
s/Wazuh dashboard/${BRAND}/g
s/ Wazuh / ${BRAND} /g
s/"Wazuh /"${BRAND} /g
s/ Wazuh"/ ${BRAND}"/g
s/'Wazuh /'${BRAND} /g
s/ Wazuh'/ ${BRAND}'/g
s/\`Wazuh /\`${BRAND} /g
s/ Wazuh\`/ ${BRAND}\`/g
s/>Wazuh</>${BRAND}</g
s/>Wazuh />${BRAND} /g
s/ Wazuh</ ${BRAND}</g
s/ Wazuh,/ ${BRAND},/g
s/ Wazuh\./ ${BRAND}./g
s/ Wazuh:/ ${BRAND}:/g
s/ Wazuh)/ ${BRAND})/g
s/(Wazuh /(${BRAND} /g
s/ Wazuh?/ ${BRAND}?/g
s/ Wazuh!/ ${BRAND}!/g
s/ Wazuh\// ${BRAND}\//g
s/background:#006BB4;color:#ffffff/background:#2f7bff;color:#ffffff/g
s/background:#006BB4;color:#fff/background:#2f7bff;color:#ffffff/g
s/color:#006BB4/color:#2f7bff/g
EOF
)
  local n=0
  while IFS= read -r -d '' f; do
    if grep -qE "Wazuh|#006BB4" "$f"; then
      sed -i "${expr}" "$f"
      n=$((n+1))
    fi
  done < <(find "${dir}/server" "${dir}/common" "${dir}/target/public" -type f -name '*.js' -print0 2>/dev/null)
  # OSD serves these precompressed variants in preference to the .js when the
  # client accepts them; after patching the .js they would be stale.
  find "${dir}/target/public" -type f \( -name '*.js.gz' -o -name '*.js.br' \) -delete 2>/dev/null || true
  # Every patched bundle must still parse, or the dashboard won't boot.
  local bad=0
  while IFS= read -r -d '' f; do
    "${OSD_ROOT}/node/bin/node" --check "$f" >/dev/null 2>&1 || { warn "syntax error after branding in $f"; bad=1; }
  done < <(find "${dir}/target/public" "${dir}/server" "${dir}/common" -type f -name '*.js' -print0 2>/dev/null)
  chown -R wazuh-dashboard:wazuh-dashboard "${dir}" 2>/dev/null || true
  log "Branded ${n} file(s) in ${dir}"
  return ${bad}
}

CHANGED=0
shopt -s nullglob
for zip in "${SCRIPT_DIR}"/*.zip; do
  id="$(zip_manifest "${zip}" id)"
  ver="$(zip_manifest "${zip}" version)"
  need="$(zip_manifest "${zip}" opensearchDashboardsVersion)"
  if [[ -z "${id}" || -z "${ver}" || -z "${need}" ]]; then
    warn "$(basename "${zip}"): no readable opensearch_dashboards.json inside — skipped."
    continue
  fi

  if [[ "${need}" != "${OSD_VERSION}" ]]; then
    warn "${id} ${ver} is built for OpenSearch Dashboards ${need} but this dashboard is ${OSD_VERSION}."
    if [[ -d "${PLUGIN_ROOT}/${id}" ]]; then
      warn "Removing the installed ${id} so the dashboard can start; drop a zip built for ${OSD_VERSION} into ${SCRIPT_DIR} and re-run."
      "${PLUGIN_CLI}" remove "${id}" --allow-root >/dev/null 2>&1 || warn "could not remove ${id}"
      CHANGED=1
    fi
    continue
  fi

  have="$(installed_version "${id}")"
  if [[ "${have}" == "${ver}" ]]; then
    log "${id} ${ver} already installed."
    # A package upgrade can reinstall stock plugin files; make sure branding holds.
    brand_plugin_files "${id}"
    continue
  fi

  if [[ -n "${have}" ]]; then
    log "Replacing ${id} ${have} with ${ver}"
    "${PLUGIN_CLI}" remove "${id}" --allow-root >/dev/null 2>&1 || warn "could not remove ${id} ${have}"
  else
    log "Installing ${id} ${ver}"
  fi
  if "${PLUGIN_CLI}" install "file://${zip}" --allow-root >/tmp/socblitz-plugin-install.log 2>&1; then
    brand_plugin_files "${id}" || true
    CHANGED=1
  else
    warn "Install of ${id} failed — see /tmp/socblitz-plugin-install.log"
    tail -5 /tmp/socblitz-plugin-install.log >&2
  fi
done

# The UEBA engine reads the alerts with the dashboard's internal user
# (kibanaserver), which the stock security config only lets touch wazuh-*.
# When the alerts index has another name (install/configure-alerts-index.sh,
# `pattern:` in wazuh.yml) grant read on it through an additive role. Needs
# the indexer admin certificate, i.e. runs on a node that hosts the indexer.
grant_alerts_read() {
  local cert=/etc/wazuh-indexer/certs/admin.pem key=/etc/wazuh-indexer/certs/admin-key.pem
  local yml=/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml pattern
  [[ -d "${PLUGIN_ROOT}/socblitzUeba" ]] || return 0
  pattern="$(grep -E '^pattern:' "${yml}" 2>/dev/null | head -1 | sed 's/^pattern:\s*//; s/["'"'"' ]//g')"
  [[ -n "${pattern}" ]] || pattern="wazuh-alerts-*"
  if [[ ! -r "${key}" ]]; then
    # Split install: the admin cert lives on the indexer host. The stock
    # wazuh-alerts-* is already readable; a custom prefix needs the manual
    # step in ../install/02-distributed-ubuntu.md (section 3a).
    [[ "${pattern}" == wazuh-alerts-* ]] || warn "no indexer admin cert here — grant kibanaserver read on ${pattern} from an indexer node (install/02-distributed-ubuntu.md, 3a) or UEBA will score nothing"
    return 0
  fi
  local body
  body="{\"cluster_permissions\":[\"cluster_composite_ops_ro\"],\"index_permissions\":[{\"index_patterns\":[\"${pattern}\",\"wazuh-alerts-*\"],\"allowed_actions\":[\"read\",\"indices:admin/mappings/get\"]}]}"
  if curl -sk --cert "${cert}" --key "${key}" -H 'Content-Type: application/json' -X PUT \
       https://127.0.0.1:9200/_plugins/_security/api/roles/socblitz_dashboard_alerts_reader -d "${body}" | grep -q '"status":"\(CREATED\|OK\)"' \
     && curl -sk --cert "${cert}" --key "${key}" -H 'Content-Type: application/json' -X PUT \
       https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/socblitz_dashboard_alerts_reader -d '{"users":["kibanaserver"]}' | grep -q '"status":"\(CREATED\|OK\)"'; then
    log "kibanaserver may read ${pattern} (role socblitz_dashboard_alerts_reader) for the UEBA engine"
  else
    warn "could not grant kibanaserver read on ${pattern}; the UEBA engine will score nothing until it can read the alerts"
  fi
}
grant_alerts_read

# With the SOC Overview installed, land there after login instead of the stock
# Wazuh home. Only the stock value is replaced, so a route someone chose by
# hand in opensearch_dashboards.yml is left alone.
set_soc_landing() {
  local yml="/etc/wazuh-dashboard/opensearch_dashboards.yml"
  [[ -d "${PLUGIN_ROOT}/socblitzSoc" && -f "${yml}" ]] || return 0
  if grep -qE '^uiSettings\.overrides\.defaultRoute:[[:space:]]*/app/wz-home[[:space:]]*$' "${yml}"; then
    sed -i -E 's#^uiSettings\.overrides\.defaultRoute:[[:space:]]*/app/wz-home[[:space:]]*$#uiSettings.overrides.defaultRoute: /app/socblitz-soc#' "${yml}"
    log "Landing page after login set to the SOC Overview (/app/socblitz-soc)"
    CHANGED=1
  elif ! grep -qE '^uiSettings\.overrides\.defaultRoute:' "${yml}"; then
    echo 'uiSettings.overrides.defaultRoute: /app/socblitz-soc' >> "${yml}"
    log "Landing page after login set to the SOC Overview (/app/socblitz-soc)"
    CHANGED=1
  fi
}
set_soc_landing

if [[ ${CHANGED} -eq 1 && ${RESTART} -eq 1 ]]; then
  log "Restarting wazuh-dashboard"
  systemctl restart wazuh-dashboard 2>/dev/null || warn "Could not restart wazuh-dashboard — restart it manually."
fi
log "Done."
