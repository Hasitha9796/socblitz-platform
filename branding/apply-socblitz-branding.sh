#!/usr/bin/env bash
#
# Applies SocBlitz branding to an already-installed Wazuh dashboard.
# Safe to re-run (idempotent) — this is exactly what the apt hook does after
# every wazuh-dashboard upgrade.
#
# What it does, and why each part is (or isn't) upgrade-proof:
#
#   1. Copies SocBlitz art into the wazuh plugin's own custom-assets
#      folder. This is the same folder the dashboard's built-in "Custom
#      branding" UI writes to, so we know it's already web-served.
#      -> This folder ships INSIDE the wazuh-dashboard package, so `apt
#         upgrade` wipes it. That's why the apt hook re-runs this script.
#
#   2. Writes an `opensearchDashboards.branding` block into
#      /etc/wazuh-dashboard/opensearch_dashboards.yml (app title, favicon,
#      header mark, loading logo).
#      -> This file is a dpkg conffile: `apt upgrade` preserves your local
#         edits on its own. The hook re-running this is just a safety net.
#
#   3. Sets the Wazuh app's own "Custom branding" advanced settings
#      (customization.logo.app / .healthcheck / .reports.header/.footer)
#      via the OpenSearch Dashboards Saved Objects/uiSettings API.
#      -> These live IN THE INDEXER, not in dashboard files, so they are
#         fully independent of the dashboard package version. Set once,
#         never touched by an upgrade.
#
#   4. Best-effort replacement of the login screen background image.
#      -> NOT part of Wazuh's documented customization API. This step
#         searches for the shipped asset by filename pattern and swaps it
#         if (and only if) it finds an unambiguous match, after taking a
#         backup. If Wazuh changes that file's name/location in a future
#         version, this step logs a warning and skips rather than guessing.
#
#   5. Replaces the stock favicon package (/ui/favicons/*) and the built-in
#      Wazuh logo SVGs that OpenSearch Dashboards / the Wazuh plugin fall
#      back to in places the branding config doesn't reach (browser tab
#      icon, PWA manifest, plugin theme logos, PDF report logo).
#      -> Same situation as step 1: inside the package tree, wiped by
#         upgrades, reapplied by the apt hook. Every file gets a
#         .socblitz.bak backup the first time it is replaced.
#
#   6. Installs the bundled dashboard plugins from ../plugins (currently the
#      case-management plugin) and brands their server-side text. See
#      ../plugins/install-plugins.sh for the version-safety rules.
#
#   7. Trims the left nav: uninstalls the stock OpenSearch apps SocBlitz
#      doesn't ship (Reporting, Alerting, Anomaly Detection, Maps,
#      Notifications), renames nav categories ("Explore" -> "Analytics",
#      "Agents management" -> "SocBlitz agents", "Server management" ->
#      "SocBlitz Server", "Indexer management" -> "SocBlitz Indexer", "Dashboard
#      management" -> "SocBlitz dashboard"), and hides
#      the Wazuh "Threat intelligence" (Threat Hunting, Vulnerability
#      Detection, MITRE ATT&CK), "Cloud security" (Docker, AWS, Google
#      Cloud, GitHub, Office 365, Microsoft Graph API) and "Security
#      operations" (IT Hygiene, PCI DSS, GDPR, HIPAA, NIST 800-53, TSC)
#      categories from the side nav.
#      -> Also inside the package tree, so also reapplied by the apt hook.
#         The renames and the hide patch prebuilt browser bundles because
#         those are compiled in, not read from config; every patched file is
#         syntax-checked and rolled back on failure.
#
# Usage:
#   sudo ./apply-socblitz-branding.sh
#   sudo WAZUH_DASHBOARD_USER=admin WAZUH_DASHBOARD_PASSWORD='...' ./apply-socblitz-branding.sh
#
# If credentials aren't provided as env vars and the script is running
# interactively, it will prompt for them. Without credentials, steps 1-2
# and 4 still run; only step 3 (the in-app logo/report settings) is skipped.

set -uo pipefail

APP_TITLE="SocBlitz"
STABLE_DIR="/opt/socblitz/branding"
PLUGINS_DIR="/opt/socblitz/plugins"
DASHBOARD_CONF="/etc/wazuh-dashboard/opensearch_dashboards.yml"
PLUGIN_ASSET_DIR="/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom/images"
DASHBOARD_URL="${DASHBOARD_URL:-https://localhost:443}"
MARK_BEGIN="# >>> SocBlitz branding (managed — do not hand-edit between markers) >>>"
MARK_END="# <<< SocBlitz branding <<<"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log()  { echo "[socblitz-branding] $*"; }
warn() { echo "[socblitz-branding] WARNING: $*" >&2; }

if [[ $EUID -ne 0 ]]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi

# Optional unattended credentials for step 3, so the apt hook can fully
# reapply branding after an upgrade with no human at the keyboard.
# Create this file yourself (chmod 600) if you want that:
#   WAZUH_DASHBOARD_USER=admin
#   WAZUH_DASHBOARD_PASSWORD=your-admin-password
if [[ -f "${STABLE_DIR}/credentials.env" ]]; then
  # shellcheck disable=SC1090
  source "${STABLE_DIR}/credentials.env"
fi

if ! systemctl cat wazuh-dashboard.service >/dev/null 2>&1; then
  warn "wazuh-dashboard.service not found on this host. Are you running this on the dashboard node?"
fi

# ---------------------------------------------------------------------------
# 0. Stage assets + this script at a stable location outside the package tree
#    so the apt hook always has something to re-run, even after upgrades.
# ---------------------------------------------------------------------------
if [[ "${SCRIPT_DIR}" != "${STABLE_DIR}" ]]; then
  log "Staging branding files to ${STABLE_DIR}"
  mkdir -p "${STABLE_DIR}"
  cp -a "${SCRIPT_DIR}/." "${STABLE_DIR}/"
  if [[ -d "${SCRIPT_DIR}/../plugins" ]]; then
    mkdir -p "${PLUGINS_DIR}"
    # Drop previously staged zips first: install-plugins.sh installs every zip
    # it finds, so an old socblitzFoo-1.0.0.zip left next to socblitzFoo-1.1.4.zip would
    # downgrade then re-upgrade the plugin on every run of the apt hook.
    rm -f "${PLUGINS_DIR:?}"/*.zip
    cp -a "${SCRIPT_DIR}/../plugins/." "${PLUGINS_DIR}/"
  fi
fi
ASSET_SRC="${STABLE_DIR}/assets"

# ---------------------------------------------------------------------------
# 1. Copy SocBlitz assets into the dashboard's own served asset folder
# ---------------------------------------------------------------------------
log "Installing SocBlitz assets into ${PLUGIN_ASSET_DIR}"
mkdir -p "${PLUGIN_ASSET_DIR}"
cp -f "${ASSET_SRC}/mark-light.svg"      "${PLUGIN_ASSET_DIR}/socblitz-mark-light.svg"
cp -f "${ASSET_SRC}/mark-dark.svg"       "${PLUGIN_ASSET_DIR}/socblitz-mark-dark.svg"
cp -f "${ASSET_SRC}/loading-light.svg"   "${PLUGIN_ASSET_DIR}/socblitz-loading-light.svg"
cp -f "${ASSET_SRC}/loading-dark.svg"    "${PLUGIN_ASSET_DIR}/socblitz-loading-dark.svg"
cp -f "${ASSET_SRC}/logo-wordmark.svg"      "${PLUGIN_ASSET_DIR}/socblitz-logo-wordmark.svg"
cp -f "${ASSET_SRC}/logo-wordmark-dark.svg" "${PLUGIN_ASSET_DIR}/socblitz-logo-wordmark-dark.svg"
chown -R wazuh-dashboard:wazuh-dashboard "${PLUGIN_ASSET_DIR}" 2>/dev/null || true

ASSET_URL_BASE="/plugins/wazuh/assets/custom/images"
# NOTE: this assumes no custom `server.basePath` is set in opensearch_dashboards.yml.
# If your dashboard sits behind a basePath, prefix ASSET_URL_BASE with it, and
# verify with your browser's devtools Network tab that the images 200 (not 404).

# ---------------------------------------------------------------------------
# 2. opensearch_dashboards.yml — app title, favicon, mark, loading logo
# ---------------------------------------------------------------------------
if [[ -f "${DASHBOARD_CONF}" ]]; then
  log "Updating ${DASHBOARD_CONF}"
  cp -n "${DASHBOARD_CONF}" "${DASHBOARD_CONF}.socblitz.bak" 2>/dev/null || true

  # Strip any previous managed block, then append a fresh one (idempotent).
  awk -v b="${MARK_BEGIN}" -v e="${MARK_END}" '
    $0==b {skip=1}
    !skip {print}
    $0==e {skip=0}
  ' "${DASHBOARD_CONF}" > "${DASHBOARD_CONF}.tmp"
  mv "${DASHBOARD_CONF}.tmp" "${DASHBOARD_CONF}"

  # theme:darkMode goes through uiSettings.overrides so it is forced on for
  # every user (including the login page, which has no user settings yet)
  # and cannot be flipped back to light from Advanced Settings. The whole
  # SocBlitz look is built on top of OpenSearch Dashboards' own dark
  # theme — the CSS layer only adds brand colours, so forcing light mode
  # would give unreadable dark-on-dark or light-on-light mixes.
  cat >> "${DASHBOARD_CONF}" <<EOF

${MARK_BEGIN}
opensearchDashboards.branding:
  applicationTitle: "${APP_TITLE}"
  logo:
    defaultUrl: "${ASSET_URL_BASE}/socblitz-logo-wordmark.svg"
    darkModeUrl: "${ASSET_URL_BASE}/socblitz-logo-wordmark-dark.svg"
  mark:
    defaultUrl: "${ASSET_URL_BASE}/socblitz-mark-light.svg"
    darkModeUrl: "${ASSET_URL_BASE}/socblitz-mark-dark.svg"
  loadingLogo:
    defaultUrl: "${ASSET_URL_BASE}/socblitz-loading-light.svg"
    darkModeUrl: "${ASSET_URL_BASE}/socblitz-loading-dark.svg"
uiSettings.overrides.theme:darkMode: true
# Login screen (security plugin): the brand image defaults to a Wazuh logo
# bundled inside the plugin, so it must be set explicitly.
opensearch_security.ui.basicauth.login.title: "${APP_TITLE}"
opensearch_security.ui.basicauth.login.subtitle: "Security Operations Platform"
opensearch_security.ui.basicauth.login.showbrandimage: true
opensearch_security.ui.basicauth.login.brandimage: "${ASSET_URL_BASE}/socblitz-logo-wordmark-dark.svg"
${MARK_END}
EOF
else
  warn "${DASHBOARD_CONF} not found — skipping step 2."
fi

# ---------------------------------------------------------------------------
# 3. In-app "Custom branding" advanced settings (persisted in the indexer)
# ---------------------------------------------------------------------------
USER="${WAZUH_DASHBOARD_USER:-}"
PASS="${WAZUH_DASHBOARD_PASSWORD:-}"
if [[ -z "${USER}" && -t 0 ]]; then
  read -rp "Wazuh dashboard admin username for in-app branding settings [admin]: " USER
  USER="${USER:-admin}"
fi
if [[ -n "${USER}" && -z "${PASS}" && -t 0 ]]; then
  read -rsp "Password for ${USER}: " PASS
  echo
fi

if [[ -n "${USER}" && -n "${PASS}" ]]; then
  log "Setting in-app custom branding via the dashboard API"
  b64() { base64 -w0 "$1" 2>/dev/null || base64 "$1"; }

  # The UI is forced to dark mode, so every in-app logo uses the dark-surface wordmark.
  APP_LOGO_B64="data:image/svg+xml;base64,$(b64 "${ASSET_SRC}/logo-wordmark-dark.svg")"
  SIDEBAR_LOGO_B64="data:image/svg+xml;base64,$(b64 "${ASSET_SRC}/mark-dark.svg")"
  HEALTHCHECK_LOGO_B64="data:image/svg+xml;base64,$(b64 "${ASSET_SRC}/loading-dark.svg")"
  # PDF reports are rendered server-side by pdfmake, which only takes raster images.
  REPORTS_LOGO_B64="data:image/png;base64,$(b64 "${ASSET_SRC}/logo-reports.png")"

  PAYLOAD=$(cat <<JSON
{
  "changes": {
    "customization.enabled": true,
    "customization.logo.app": "${APP_LOGO_B64}",
    "customization.logo.sidebar": "${SIDEBAR_LOGO_B64}",
    "customization.logo.healthcheck": "${HEALTHCHECK_LOGO_B64}",
    "customization.logo.reports": "${REPORTS_LOGO_B64}",
    "customization.reports.header": "SocBlitz\nCyber Safe Together",
    "customization.reports.footer": "SocBlitz"
  }
}
JSON
)

  HTTP_CODE=$(curl -sk -o /tmp/socblitz-settings-response.json -w "%{http_code}" \
    -u "${USER}:${PASS}" \
    -X POST "${DASHBOARD_URL}/api/opensearch-dashboards/settings" \
    -H "osd-xsrf: true" \
    -H "content-type: application/json" \
    -d "${PAYLOAD}")

  if [[ "${HTTP_CODE}" == "200" ]]; then
    log "In-app branding settings applied."
  else
    warn "Settings API returned HTTP ${HTTP_CODE}. Response saved to /tmp/socblitz-settings-response.json"
    warn "(Some Wazuh versions rename settings, e.g. dropped customization.logo.sidebar in 4.8+ —"
    warn " check that response and adjust the field names in this script if needed.)"
  fi
else
  warn "No credentials supplied — skipped in-app branding settings (step 3)."
  warn "Re-run with WAZUH_DASHBOARD_PASSWORD set, or configure manually under"
  warn "Dashboard management > App Settings > Custom branding."
fi

# ---------------------------------------------------------------------------
# 4. Best-effort: login screen background
# ---------------------------------------------------------------------------
log "Looking for the login background asset to replace (best-effort, not an official hook)"
mapfile -t CANDIDATES < <(
  find /usr/share/wazuh-dashboard -type f \
    \( -iname "*login*bg*.svg" -o -iname "*login*background*.svg" -o -iname "*login*bg*.png" \) \
    2>/dev/null
)

if [[ "${#CANDIDATES[@]}" -eq 1 ]]; then
  TARGET="${CANDIDATES[0]}"
  log "Found login background asset: ${TARGET}"
  if [[ ! -f "${TARGET}.socblitz.bak" ]]; then
    cp -a "${TARGET}" "${TARGET}.socblitz.bak"
  fi
  case "${TARGET}" in
    *.svg) cp -f "${ASSET_SRC}/login-background.svg" "${TARGET}" ;;
    *.png)
      if command -v rsvg-convert >/dev/null 2>&1; then
        rsvg-convert -o "${TARGET}" "${ASSET_SRC}/login-background.svg"
      else
        warn "Target is a .png and rsvg-convert isn't installed; leaving it untouched."
        warn "Install librsvg2-bin, or manually convert ${ASSET_SRC}/login-background.svg."
      fi
      ;;
  esac
  log "Login background replaced (backup kept at ${TARGET}.socblitz.bak)."
elif [[ "${#CANDIDATES[@]}" -eq 0 ]]; then
  warn "No login background asset found by filename pattern — skipped."
  warn "This Wazuh version may name/locate it differently. The art is staged at"
  warn "${ASSET_SRC}/login-background.svg for manual wiring if you want it."
else
  warn "Found ${#CANDIDATES[@]} possible login background files — ambiguous, skipping to avoid a bad guess:"
  printf '  %s\n' "${CANDIDATES[@]}" >&2
fi

# ---------------------------------------------------------------------------
# 5. Stock favicon package + built-in Wazuh logo fallbacks
#    The <link rel="icon"> tags OpenSearch Dashboards emits point at
#    /ui/favicons/* and ignore branding.faviconUrl, and both OSD core and the
#    Wazuh plugin ship Wazuh SVGs they fall back to wherever the branding
#    config isn't consulted. Overwrite them in place (backup once).
# ---------------------------------------------------------------------------
OSD_ROOT="/usr/share/wazuh-dashboard"
CORE_ASSETS="${OSD_ROOT}/src/core/server/core_app/assets"

# replace_asset <target> <source>: overwrite target with source, keeping a
# one-time .socblitz.bak and the target's original owner/mode.
replace_asset() {
  local target="$1" source="$2"
  [[ -f "${target}" ]] || return 1
  [[ -f "${target}.socblitz.bak" ]] || cp -a "${target}" "${target}.socblitz.bak"
  cp -f "${source}" "${target}"
  chown --reference="${target}.socblitz.bak" "${target}" 2>/dev/null || true
  chmod --reference="${target}.socblitz.bak" "${target}" 2>/dev/null || true
}

if [[ -d "${CORE_ASSETS}/favicons" ]]; then
  log "Replacing favicon package in ${CORE_ASSETS}/favicons"
  for f in "${ASSET_SRC}"/favicons/*; do
    replace_asset "${CORE_ASSETS}/favicons/$(basename "${f}")" "${f}" \
      || warn "favicons/$(basename "${f}") is not shipped by this Wazuh version — skipped."
  done
else
  warn "${CORE_ASSETS}/favicons not found — this Wazuh version keeps favicons elsewhere; skipped."
fi

if [[ -d "${CORE_ASSETS}/logos" ]]; then
  log "Replacing built-in Wazuh logo fallbacks in ${CORE_ASSETS}/logos"
  for f in wazuh_dashboards.svg wazuh_dashboards_on_light.svg; do
    replace_asset "${CORE_ASSETS}/logos/${f}" "${ASSET_SRC}/logo-wordmark.svg" || true
  done
  replace_asset "${CORE_ASSETS}/logos/wazuh_dashboards_on_dark.svg" "${ASSET_SRC}/logo-wordmark-dark.svg" || true
  for f in wazuh.svg wazuh_on_light.svg wazuh_mark.svg wazuh_mark_on_light.svg \
           wazuh_center_mark.svg wazuh_center_mark_on_light.svg; do
    replace_asset "${CORE_ASSETS}/logos/${f}" "${ASSET_SRC}/mark-light.svg" || true
  done
  for f in wazuh_on_dark.svg wazuh_mark_on_dark.svg wazuh_center_mark_on_dark.svg; do
    replace_asset "${CORE_ASSETS}/logos/${f}" "${ASSET_SRC}/mark-dark.svg" || true
  done
  for f in spinner.svg spinner_on_light.svg; do
    replace_asset "${CORE_ASSETS}/logos/${f}" "${ASSET_SRC}/loading-light.svg" || true
  done
  replace_asset "${CORE_ASSETS}/logos/spinner_on_dark.svg" "${ASSET_SRC}/loading-dark.svg" || true
fi

PLUGIN_IMAGES="${OSD_ROOT}/plugins/wazuh/public/assets/images"
if [[ -d "${PLUGIN_IMAGES}/themes" ]]; then
  log "Replacing Wazuh plugin theme logos in ${PLUGIN_IMAGES}/themes"
  replace_asset "${PLUGIN_IMAGES}/themes/light/logo.svg" "${ASSET_SRC}/logo-wordmark.svg" || true
  replace_asset "${PLUGIN_IMAGES}/themes/dark/logo.svg"  "${ASSET_SRC}/logo-wordmark-dark.svg" || true
  replace_asset "${PLUGIN_IMAGES}/themes/light/icon.svg" "${ASSET_SRC}/mark-light.svg" || true
  replace_asset "${PLUGIN_IMAGES}/themes/dark/icon.svg"  "${ASSET_SRC}/mark-dark.svg" || true
fi
replace_asset "${PLUGIN_IMAGES}/logo_reports.png" "${ASSET_SRC}/logo-reports.png" \
  || warn "${PLUGIN_IMAGES}/logo_reports.png not found — PDF report logo left as-is."

# ---------------------------------------------------------------------------
# 6. Bundled dashboard plugins (../plugins/*.zip), installed and branded.
#    A wazuh-dashboard upgrade can drop them, so this runs every time.
# ---------------------------------------------------------------------------
if [[ -x "${PLUGINS_DIR}/install-plugins.sh" ]]; then
  "${PLUGINS_DIR}/install-plugins.sh" --no-restart
fi

# ---------------------------------------------------------------------------
# 7. Left-nav trim + rename
#
#    7a. Remove the stock OpenSearch Dashboards apps SocBlitz doesn't
#        ship (Reporting, Alerting, Anomaly Detection, Maps, Notifications).
#        Uninstalling beats hiding the nav link: the app is gone from the menu
#        AND unreachable by direct URL, and its bundles stop being served.
#        All five are leaf plugins — nothing else lists them in
#        requiredPlugins — so removing them can't cascade into a boot failure.
#
#    7b. Rename nav categories per NAV_RENAMES. The labels are baked into the
#        prebuilt browser bundles rather than read from config, so they have
#        to be patched in place. OSD core's category list is inlined into
#        every plugin bundle that imports it, and the Wazuh plugin carries
#        its own copies (its wz-app-category-* ids plus one plain literal it
#        uses for the Overview page cards), so all of them are rewritten.
#
#    7c. Hide the Wazuh nav categories in HIDDEN_NAV_CATEGORIES. Unlike 7a
#        these can't be uninstalled: Threat Hunting, Docker, AWS and the rest
#        are not plugins but apps that the one wazuh plugin
#        registers from a static list through a single
#        core.application.register() call. That call is patched to pass
#        navLinkStatus = hidden for every app whose category is listed, and
#        OSD then drops both the links and the now-empty category from the
#        side nav. The apps stay reachable by direct URL and still show as
#        cards on the Wazuh Overview page.
#
#    -> Both live inside the package tree, so `apt upgrade` restores the stock
#       plugins and labels. The apt hook re-runs this script, which reapplies.
# ---------------------------------------------------------------------------
# "<anchor>|<stock label>|<new label>". The anchor is the exact minified text
# right before the label — the category's i18n id for the copies that go
# through i18n.translate(), the surrounding object keys for Wazuh's plain
# literal — so nothing but that one label can match; the loop appends the
# closing quote. Labels can't contain | or ". To keep a stock name, delete
# its line and re-run.
NAV_RENAMES=(
  'exploreNavList.label",{defaultMessage:"|Explore|Analytics'
  'wz-app-category-agents-management",{defaultMessage:"|Agents management|SocBlitz agents'
  'wz-app-category-server-management",{defaultMessage:"|Server management|SocBlitz Server'
  'managementNavList.label",{defaultMessage:"|Indexer management|SocBlitz Indexer'
  '{id:"management",label:"|Indexer management|SocBlitz Indexer'
  'dashboardManagementNavList.label",{defaultMessage:"|Dashboard management|SocBlitz dashboard'
  'wz-app-category-dashboard-management",{defaultMessage:"|Dashboard management|SocBlitz dashboard'
)
UNSHIPPED_PLUGINS=(
  reportsDashboards          # "Reporting"
  alertingDashboards         # "Alerting"
  anomalyDetectionDashboards # "Anomaly Detection"
  customImportMapDashboards  # "Maps"
  notificationsDashboards    # "Notifications"
)
HIDDEN_NAV_CATEGORIES=(
  wz-category-threat-intelligence # "Threat intelligence"
  wz-category-cloud-security      # "Cloud security" (Docker, AWS, GCP, GitHub, Office 365, MS Graph)
  wz-category-security-operations # "Security operations" (IT Hygiene, PCI DSS, GDPR, HIPAA, NIST 800-53, TSC)
  # Stock "Agents management" — replaced by the socblitzAgents plugin, which puts
  # the agent list, the SocBlitz Agent deploy wizard and group configuration under
  # its own "SocBlitz Agents" category. Hidden rather than renamed so there is only
  # one agents entry in the menu.
  wz-category-agents-management   # "Agents management"
  # Stock "Home → Overview" (wz-home, the only app in this category) — the
  # socblitzSoc "SOC → SOC Overview" console replaces it as the landing page.
  # Wazuh breadcrumbs and links into /app/wz-home still work.
  wz-category-home                # "Home" (Overview)
)

PLUGIN_CLI="${OSD_ROOT}/bin/opensearch-dashboards-plugin"
if [[ -x "${PLUGIN_CLI}" ]]; then
  for id in "${UNSHIPPED_PLUGINS[@]}"; do
    if [[ -d "${OSD_ROOT}/plugins/${id}" ]]; then
      log "Removing unshipped dashboard app: ${id}"
      "${PLUGIN_CLI}" remove "${id}" --allow-root >/dev/null 2>&1 \
        || warn "could not remove ${id} — it will still show in the menu."
    fi
  done
else
  warn "${PLUGIN_CLI} not found — skipped removing unshipped apps (step 7a)."
fi

# Candidate bundles are found by anchor alone, so an already-renamed file is
# still a candidate (the rewrite is then a no-op) and a re-run doesn't
# misreport "nothing found". Every rename is literal (\Q...\E), no escaping
# of the minified text needed.
SOCBLITZ_RENAMES="$(printf '%s\n' "${NAV_RENAMES[@]}")"
export SOCBLITZ_RENAMES
GREP_ANCHORS=()
for spec in "${NAV_RENAMES[@]}"; do GREP_ANCHORS+=(-e "${spec%%|*}"); done
log "Renaming nav categories: $(printf '%s\n' "${NAV_RENAMES[@]}" | awk -F'|' '!seen[$2 FS $3]++ {printf "%s\"%s\" -> \"%s\"", (n++?", ":""), $2, $3}')"
NAV_PATCHED=0
while IFS= read -r f; do
  [[ -f "${f}.socblitz.bak" ]] || cp -a "${f}" "${f}.socblitz.bak"
  cp -a "${f}" "${f}.socblitz-pre7b"
  perl -pi -e '
    BEGIN { @renames = map { [ split /\|/, $_, 3 ] } split /\n/, $ENV{SOCBLITZ_RENAMES}; }
    for my $r (@renames) { my ($anchor, $old, $new) = @$r; s/\Q$anchor$old"\E/$anchor$new"/g; }
  ' "${f}"
  if "${OSD_ROOT}/node/bin/node" --check "${f}" >/dev/null 2>&1; then
    NAV_PATCHED=$((NAV_PATCHED+1))
    chown --reference="${f}.socblitz-pre7b" "${f}" 2>/dev/null || true
    # OSD serves these precompressed variants ahead of the .js, so a stale one
    # would silently undo the rename for any browser sending Accept-Encoding.
    rm -f "${f}.gz" "${f}.br"
  else
    warn "syntax error after renaming nav categories in ${f} — restoring it."
    cp -f "${f}.socblitz-pre7b" "${f}"
  fi
  rm -f "${f}.socblitz-pre7b"
done < <(grep -rlF "${GREP_ANCHORS[@]}" \
           "${OSD_ROOT}/src/core/target/public" "${OSD_ROOT}/plugins" \
           --include="*.js" 2>/dev/null)

# The server-side source isn't what the browser renders, but leaving it with
# the stock names makes the next person debugging this chase the wrong file.
# Only the core i18n categories live there (core.ui.<id>).
CORE_CATEGORIES="${OSD_ROOT}/src/core/utils/default_app_categories.js"
if [[ -f "${CORE_CATEGORIES}" ]]; then
  [[ -f "${CORE_CATEGORIES}.socblitz.bak" ]] || cp -a "${CORE_CATEGORIES}" "${CORE_CATEGORIES}.socblitz.bak"
  for spec in "${NAV_RENAMES[@]}"; do
    anchor="${spec%%|*}"; rest="${spec#*|}"
    [[ "${anchor}" =~ ^([A-Za-z]+NavList\.label)\" ]] || continue
    SOCBLITZ_ID="${BASH_REMATCH[1]}" SOCBLITZ_OLD="${rest%%|*}" SOCBLITZ_NEW="${rest#*|}" \
      perl -0pi -e 's/(core\.ui\.\Q$ENV{SOCBLITZ_ID}\E\x27.*?defaultMessage: \x27)\Q$ENV{SOCBLITZ_OLD}\E(\x27)/$1$ENV{SOCBLITZ_NEW}$2/s' "${CORE_CATEGORIES}"
  done
fi

if [[ ${NAV_PATCHED} -eq 0 ]]; then
  warn "Found no bundle carrying any of the nav category labels — this Wazuh version"
  warn "may name them differently. The left nav will be untouched."
else
  log "Applied nav category renames in ${NAV_PATCHED} bundle(s)."
fi

# Hide whole Wazuh nav categories (7c). The register call is matched together
# with the destructuring right before it, so `category` is guaranteed to be
# the app's category id in scope. A sentinel comment marks our insertion so a
# re-run replaces the previous list instead of stacking a second one, and an
# empty HIDDEN_NAV_CATEGORIES strips it again.
WAZUH_BUNDLE="${OSD_ROOT}/plugins/wazuh/target/public/wazuh.plugin.js"
if [[ -f "${WAZUH_BUNDLE}" ]]; then
  HIDDEN_JS=""
  for id in ${HIDDEN_NAV_CATEGORIES[@]+"${HIDDEN_NAV_CATEGORIES[@]}"}; do
    HIDDEN_JS+="\"${id}\","
  done
  if [[ -n "${HIDDEN_JS}" ]]; then
    log "Hiding nav categories from the side nav: ${HIDDEN_NAV_CATEGORIES[*]}"
    HIDDEN_INJECT="/*socblitz-hidden-nav*/...([${HIDDEN_JS%,}].includes(category)?{navLinkStatus:3}:{}),"
  else
    HIDDEN_INJECT=""
  fi
  [[ -f "${WAZUH_BUNDLE}.socblitz.bak" ]] || cp -a "${WAZUH_BUNDLE}" "${WAZUH_BUNDLE}.socblitz.bak"
  cp -a "${WAZUH_BUNDLE}" "${WAZUH_BUNDLE}.socblitz-pre7c"
  if SOCBLITZ_INJECT="${HIDDEN_INJECT}" perl -0pi -e '
      s/(\{category:category,id:id,title:title,redirectTo:redirectTo,order:order\}=app;core\.application\.register\(\{id:id,title:title,order:order,)(?:\/\*socblitz-hidden-nav\*\/.*?:\{\}\),)?/$1$ENV{SOCBLITZ_INJECT}/s
        or die "register call not found\n"' "${WAZUH_BUNDLE}" 2>/dev/null \
     && "${OSD_ROOT}/node/bin/node" --check "${WAZUH_BUNDLE}" >/dev/null 2>&1; then
    chown --reference="${WAZUH_BUNDLE}.socblitz-pre7c" "${WAZUH_BUNDLE}" 2>/dev/null || true
    rm -f "${WAZUH_BUNDLE}.gz" "${WAZUH_BUNDLE}.br"
  else
    warn "could not patch the wazuh app registration in ${WAZUH_BUNDLE} — this Wazuh"
    warn "version may register its apps differently. Nav categories left as-is."
    cp -f "${WAZUH_BUNDLE}.socblitz-pre7c" "${WAZUH_BUNDLE}"
  fi
  rm -f "${WAZUH_BUNDLE}.socblitz-pre7c"
else
  warn "${WAZUH_BUNDLE} not found — skipped hiding nav categories (step 7c)."
fi

# ---------------------------------------------------------------------------
# 8. Install the apt hook so future upgrades reapply steps 1, 2, 4, 5, 6 and 7
# ---------------------------------------------------------------------------
HOOK_SRC="${STABLE_DIR}/99-socblitz-dashboard-branding"
HOOK_DST="/etc/apt/apt.conf.d/99-socblitz-dashboard-branding"
if [[ -f "${HOOK_SRC}" ]]; then
  cp -f "${HOOK_SRC}" "${HOOK_DST}"
  log "Installed apt hook: ${HOOK_DST}"
fi

log "Restarting wazuh-dashboard"
systemctl restart wazuh-dashboard 2>/dev/null || warn "Could not restart wazuh-dashboard — restart it manually."

# Record the version we just branded so the apt hook only re-fires on real changes.
dpkg-query -W -f='${Version}' wazuh-dashboard > "${STABLE_DIR}/.last-applied-version" 2>/dev/null || true

log "Done."
