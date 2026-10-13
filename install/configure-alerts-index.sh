#!/usr/bin/env bash
#
# Gives the Wazuh alerts index a custom name, shard count and replica count,
# and makes that index pattern the dashboard's default.
#
#   stock:   wazuh-alerts-4.x-YYYY.MM.dd   (pattern wazuh-alerts-*)
#   after:   <name>-alerts-4.x-YYYY.MM.dd  (pattern <name>-alerts-*)
#
# Where the alerts index name actually comes from, and what this touches:
#
#   1. Filebeat's `wazuh` module names the index from its `index_prefix`
#      variable (see /usr/share/filebeat/module/wazuh/alerts/manifest.yml —
#      the ingest pipeline's date_index_name processor uses it). It is
#      overridden per fileset in /etc/filebeat/filebeat.yml as
#      `var.index_prefix`. Archives get the same prefix so the two stay
#      together. That file is a dpkg conffile: package upgrades keep it.
#
#   2. The index template (/etc/filebeat/wazuh-template.json — downloaded by
#      the Wazuh installer, not owned by any package) carries the index
#      patterns and the shard/replica settings. It is rewritten to match the
#      new prefix and the requested counts, pushed to the indexer straight
#      away as the `wazuh` template, and `setup.template.overwrite: true` is
#      set so every Filebeat start re-pushes it.
#      Stock ships `index.auto_expand_replicas: 0-1`, which would silently
#      override the replica count on a multi-node cluster; it is turned off
#      so the number you enter is the number you get.
#
#   3. The dashboard's Wazuh app config
#      (/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml — under data/,
#      preserved by dashboard upgrades) gets `pattern: <name>-alerts-*` and
#      `alerts.sample.prefix: <name>-alerts-4.x-`. The index pattern is then
#      created through the dashboard API and set as the default index, so
#      Discover and the Wazuh app open on it from the first login. (The
#      Wazuh health check would create it on first login anyway; doing it
#      here just means nobody sees the stock name first.)
#
# What it deliberately leaves alone: wazuh-monitoring-*, wazuh-statistics-*
# and wazuh-states-* are separate indices with their own templates, not
# alerts, and the Wazuh app addresses them by their own settings.
#
# Alerts already indexed under the stock name stay where they are. The new
# pattern doesn't match them, so they disappear from the dashboard unless you
# reindex them or add wazuh-alerts-* as a second pattern. On a fresh install
# that's a few minutes of the manager's own startup noise.
#
# Usage (interactive — prompts for anything not given):
#   sudo ./configure-alerts-index.sh
# Unattended:
#   sudo INDEX_PREFIX=socblitz INDEX_SHARDS=3 INDEX_REPLICAS=0 \
#        INDEXER_PASSWORD='...' ./configure-alerts-index.sh
#
# Runs on whichever node it is on: the Filebeat part needs the Wazuh server,
# the dashboard part needs wazuh-dashboard; each is skipped with a note when
# its component isn't installed on this host. Safe to re-run — every edit is
# a replace, not an append, and the API calls tolerate "already exists".
#
# Env overrides: INDEX_PREFIX INDEX_SHARDS INDEX_REPLICAS
#                INDEXER_URL INDEXER_USER INDEXER_PASSWORD DASHBOARD_URL
#                SKIP_SERVICES=1 (no restarts, no API calls — for dry runs)
#                FILEBEAT_CONF FILEBEAT_TEMPLATE WAZUH_APP_CONF (paths)

set -uo pipefail

FILEBEAT_CONF="${FILEBEAT_CONF:-/etc/filebeat/filebeat.yml}"
FILEBEAT_TEMPLATE="${FILEBEAT_TEMPLATE:-/etc/filebeat/wazuh-template.json}"
WAZUH_APP_CONF="${WAZUH_APP_CONF:-/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml}"
DASHBOARD_YML="/etc/wazuh-dashboard/opensearch_dashboards.yml"
STATE_FILE="/opt/socblitz/alerts-index.env"
INDEXER_URL="${INDEXER_URL:-https://127.0.0.1:9200}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASSWORD="${INDEXER_PASSWORD:-}"
SKIP_SERVICES="${SKIP_SERVICES:-0}"

log()  { echo "[alerts-index] $*"; }
warn() { echo "[alerts-index] WARNING: $*" >&2; }
die()  { echo "[alerts-index] ERROR: $*" >&2; exit 1; }

if [[ $EUID -ne 0 ]]; then
  echo "Run this as root (sudo)." >&2
  exit 1
fi

# Previous answers, so a re-run (e.g. on the dashboard node after doing the
# server node) doesn't ask again. Explicit env vars still win.
if [[ -f "${STATE_FILE}" ]]; then
  # shellcheck disable=SC1090
  source <(sed -E 's/^([A-Z_]+)=/[[ -n "${\1:-}" ]] || \1=/' "${STATE_FILE}")
fi

# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------
# OpenSearch index names: lowercase, no spaces, none of \ / * ? " < > | , # :
# and can't start with - _ or +. Keep it to what's safe in a shell too.
valid_prefix() { [[ "$1" =~ ^[a-z0-9][a-z0-9_-]{0,50}$ ]]; }
valid_int()    { [[ "$1" =~ ^[0-9]+$ ]]; }

if [[ -z "${INDEX_PREFIX:-}" ]]; then
  [[ -t 0 ]] || die "INDEX_PREFIX not set and no terminal to ask on."
  while :; do
    read -rp "Index name prefix (alerts go to <prefix>-alerts-4.x-YYYY.MM.dd) [socblitz]: " INDEX_PREFIX
    INDEX_PREFIX="${INDEX_PREFIX:-socblitz}"
    valid_prefix "${INDEX_PREFIX}" && break
    echo "  Use lowercase letters, digits, - or _ (must start with a letter or digit)."
  done
fi
valid_prefix "${INDEX_PREFIX}" || die "INDEX_PREFIX '${INDEX_PREFIX}' is not a valid index name prefix."

if [[ -z "${INDEX_SHARDS:-}" ]]; then
  [[ -t 0 ]] || die "INDEX_SHARDS not set and no terminal to ask on."
  while :; do
    read -rp "Primary shards per daily alerts index [3]: " INDEX_SHARDS
    INDEX_SHARDS="${INDEX_SHARDS:-3}"
    valid_int "${INDEX_SHARDS}" && [[ "${INDEX_SHARDS}" -ge 1 ]] && break
    echo "  Enter a whole number of 1 or more."
  done
fi
valid_int "${INDEX_SHARDS}" && [[ "${INDEX_SHARDS}" -ge 1 ]] || die "INDEX_SHARDS must be an integer >= 1."

if [[ -z "${INDEX_REPLICAS:-}" ]]; then
  [[ -t 0 ]] || die "INDEX_REPLICAS not set and no terminal to ask on."
  while :; do
    read -rp "Replicas per shard (0 for a single indexer node) [0]: " INDEX_REPLICAS
    INDEX_REPLICAS="${INDEX_REPLICAS:-0}"
    valid_int "${INDEX_REPLICAS}" && break
    echo "  Enter a whole number of 0 or more."
  done
fi
valid_int "${INDEX_REPLICAS}" || die "INDEX_REPLICAS must be an integer >= 0."

ALERTS_PREFIX="${INDEX_PREFIX}-alerts-4.x-"
ARCHIVES_PREFIX="${INDEX_PREFIX}-archives-4.x-"
ALERTS_PATTERN="${INDEX_PREFIX}-alerts-*"

log "Alerts index: ${ALERTS_PREFIX}YYYY.MM.dd  (pattern ${ALERTS_PATTERN}), ${INDEX_SHARDS} shard(s) x ${INDEX_REPLICAS} replica(s)"

# Only the API steps need the indexer password. Ask for it once if we can.
need_api=0
[[ "${SKIP_SERVICES}" == "1" ]] || need_api=1
if [[ ${need_api} -eq 1 && -z "${INDEXER_PASSWORD}" && -t 0 ]]; then
  read -rsp "Indexer '${INDEXER_USER}' password (to push the template and create the index pattern; blank to skip): " INDEXER_PASSWORD
  echo
fi
api() { # api <method> <url> [json-body]
  curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" -X "$1" "$2" \
       -H "osd-xsrf: true" -H "content-type: application/json" \
       ${3:+-d "$3"} -o "${API_OUT}" -w "%{http_code}"
}
API_OUT="$(mktemp)"; trap 'rm -f "${API_OUT}"' EXIT

# ---------------------------------------------------------------------------
# 1 + 2. Filebeat: module prefix, template, push template, restart
# ---------------------------------------------------------------------------
if [[ -f "${FILEBEAT_CONF}" ]]; then
  log "Filebeat: setting the wazuh module index prefix in ${FILEBEAT_CONF}"
  [[ -f "${FILEBEAT_CONF}.socblitz.bak" ]] || cp -a "${FILEBEAT_CONF}" "${FILEBEAT_CONF}.socblitz.bak"

  # Keep whatever the archives fileset was set to; everything else in the
  # block is regenerated. The block runs from `filebeat.modules:` to the next
  # top-level key (first column, not a comment).
  archives_enabled="$(awk '
    /^filebeat\.modules:/ {inblk=1; next}
    inblk && /^[^ #]/ {inblk=0}
    inblk && /^ *archives:/ {inarch=1; next}
    inblk && inarch && /^ *enabled:/ {print $2; exit}
    inblk && inarch && /^    [a-z]/ {inarch=0}
  ' "${FILEBEAT_CONF}")"
  archives_enabled="${archives_enabled:-false}"

  awk -v alerts="${ALERTS_PREFIX}" -v archives="${ARCHIVES_PREFIX}" -v arch_on="${archives_enabled}" '
    /^filebeat\.modules:/ {
      print "filebeat.modules:"
      print "  - module: wazuh"
      print "    alerts:"
      print "      enabled: true"
      print "      var.index_prefix: " alerts
      print "    archives:"
      print "      enabled: " arch_on
      print "      var.index_prefix: " archives
      print ""
      skip=1; next
    }
    skip && /^[^ #]/ {skip=0}
    skip {next}
    {print}
  ' "${FILEBEAT_CONF}" > "${FILEBEAT_CONF}.tmp" && mv "${FILEBEAT_CONF}.tmp" "${FILEBEAT_CONF}"

  # Make Filebeat re-push the (now customised) template on every start;
  # without this it only loads a template that doesn't exist yet.
  if grep -q '^setup\.template\.overwrite:' "${FILEBEAT_CONF}"; then
    sed -i 's/^setup\.template\.overwrite:.*/setup.template.overwrite: true/' "${FILEBEAT_CONF}"
  elif grep -q '^setup\.template\.json\.name:' "${FILEBEAT_CONF}"; then
    sed -i "/^setup\.template\.json\.name:/a setup.template.overwrite: true" "${FILEBEAT_CONF}"
  else
    printf '\nsetup.template.overwrite: true\n' >> "${FILEBEAT_CONF}"
  fi
  chmod --reference="${FILEBEAT_CONF}.socblitz.bak" "${FILEBEAT_CONF}" 2>/dev/null || true

  if [[ -f "${FILEBEAT_TEMPLATE}" ]]; then
    log "Filebeat: rewriting ${FILEBEAT_TEMPLATE} (patterns, shards, replicas)"
    [[ -f "${FILEBEAT_TEMPLATE}.socblitz.bak" ]] || cp -a "${FILEBEAT_TEMPLATE}" "${FILEBEAT_TEMPLATE}.socblitz.bak"
    python3 - "${FILEBEAT_TEMPLATE}" "${ALERTS_PREFIX}*" "${ARCHIVES_PREFIX}*" "${INDEX_SHARDS}" "${INDEX_REPLICAS}" <<'EOF' \
      || die "could not rewrite ${FILEBEAT_TEMPLATE} — is it valid JSON?"
import json, sys
path, alerts, archives, shards, replicas = sys.argv[1:]
with open(path) as f:
    t = json.load(f)
t["index_patterns"] = [alerts, archives]
s = t.setdefault("settings", {})
s["index.number_of_shards"] = shards
s["index.number_of_replicas"] = replicas
# Stock "0-1" would override the replica count as soon as a second node joins.
s["index.auto_expand_replicas"] = "false"
with open(path, "w") as f:
    json.dump(t, f, indent=2)
    f.write("\n")
EOF
    chmod --reference="${FILEBEAT_TEMPLATE}.socblitz.bak" "${FILEBEAT_TEMPLATE}" 2>/dev/null || true
  else
    warn "${FILEBEAT_TEMPLATE} not found — template patterns/shards/replicas NOT changed."
  fi

  if command -v filebeat >/dev/null 2>&1; then
    filebeat test config -c "${FILEBEAT_CONF}" >/dev/null 2>&1 \
      || { warn "filebeat rejects the new config — restoring ${FILEBEAT_CONF}.socblitz.bak"; cp -f "${FILEBEAT_CONF}.socblitz.bak" "${FILEBEAT_CONF}"; die "Filebeat config test failed."; }
  fi

  if [[ "${SKIP_SERVICES}" != "1" ]]; then
    if [[ -n "${INDEXER_PASSWORD}" && -f "${FILEBEAT_TEMPLATE}" ]]; then
      log "Indexer: pushing the template as 'wazuh' to ${INDEXER_URL}"
      code="$(curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" -X PUT "${INDEXER_URL}/_template/wazuh" \
                -H "content-type: application/json" --data-binary "@${FILEBEAT_TEMPLATE}" -o "${API_OUT}" -w "%{http_code}")"
      [[ "${code}" == "200" ]] || warn "template push returned HTTP ${code}: $(head -c 300 "${API_OUT}") — Filebeat will retry it on restart."
    else
      warn "No indexer password — template not pushed now; Filebeat pushes it when it restarts."
    fi
    log "Restarting filebeat"
    systemctl restart filebeat 2>/dev/null || warn "Could not restart filebeat — restart it manually."
  fi
else
  log "No ${FILEBEAT_CONF} on this host — Filebeat/template steps skipped (not the Wazuh server node)."
fi

# ---------------------------------------------------------------------------
# 3. Dashboard: Wazuh app pattern, index pattern object, default index
# ---------------------------------------------------------------------------
if [[ -f "${WAZUH_APP_CONF}" ]]; then
  log "Dashboard: setting pattern and sample prefix in ${WAZUH_APP_CONF}"
  [[ -f "${WAZUH_APP_CONF}.socblitz.bak" ]] || cp -a "${WAZUH_APP_CONF}" "${WAZUH_APP_CONF}.socblitz.bak"
  # set_key <key> <value>: replace the live or commented-out line for the key
  # (the stock file documents each key as "# key: default"), else append.
  set_key() {
    local key="$1" val="$2"
    if grep -qE "^#? ?${key//./\\.}: " "${WAZUH_APP_CONF}"; then
      sed -i -E "s|^#? ?${key//./\\.}: .*|${key}: ${val}|" "${WAZUH_APP_CONF}"
    else
      printf '%s: %s\n' "${key}" "${val}" >> "${WAZUH_APP_CONF}"
    fi
  }
  set_key "pattern" "${ALERTS_PATTERN}"
  set_key "alerts.sample.prefix" "${ALERTS_PREFIX}"
  chown --reference="${WAZUH_APP_CONF}.socblitz.bak" "${WAZUH_APP_CONF}" 2>/dev/null || true
  chmod --reference="${WAZUH_APP_CONF}.socblitz.bak" "${WAZUH_APP_CONF}" 2>/dev/null || true

  if [[ "${SKIP_SERVICES}" != "1" ]]; then
    log "Restarting wazuh-dashboard"
    systemctl restart wazuh-dashboard 2>/dev/null || warn "Could not restart wazuh-dashboard — restart it manually."

    if [[ -n "${INDEXER_PASSWORD}" ]]; then
      if [[ -z "${DASHBOARD_URL:-}" ]]; then
        port="$(grep -E '^server\.port:' "${DASHBOARD_YML}" 2>/dev/null | awk '{print $2}')"
        DASHBOARD_URL="https://127.0.0.1:${port:-443}"
      fi
      # Wait for the dashboard to answer (401 = up, just wants a login).
      for _ in $(seq 1 60); do
        c="$(curl -sk -o /dev/null -w '%{http_code}' "${DASHBOARD_URL}/api/status")"
        [[ "${c}" == "200" || "${c}" == "401" ]] && break
        sleep 2
      done
      log "Dashboard: creating index pattern ${ALERTS_PATTERN} and making it the default"
      code="$(api POST "${DASHBOARD_URL}/api/saved_objects/index-pattern/${ALERTS_PATTERN}" \
                "{\"attributes\":{\"title\":\"${ALERTS_PATTERN}\",\"timeFieldName\":\"timestamp\"}}")"
      case "${code}" in
        200) ;;
        409) log "Dashboard: index pattern already exists." ;;
        *)   warn "index pattern create returned HTTP ${code}: $(head -c 300 "${API_OUT}")";;
      esac
      code="$(api POST "${DASHBOARD_URL}/api/opensearch-dashboards/settings" \
                "{\"changes\":{\"defaultIndex\":\"${ALERTS_PATTERN}\"}}")"
      [[ "${code}" == "200" ]] || warn "defaultIndex update returned HTTP ${code}: $(head -c 300 "${API_OUT}")"

      # The Wazuh app remembers the last index pattern each browser picked and
      # re-selects it on the next visit. If the dashboard was opened before
      # this ran, that is the stock wazuh-alerts-*, which no template covers
      # any more — the health check then fails with "No template found for
      # the selected index-pattern title [wazuh-alerts-*]". Removing the stale
      # object makes the app fall back to the configured pattern.
      if [[ "${ALERTS_PATTERN}" != "wazuh-alerts-*" ]]; then
        code="$(api DELETE "${DASHBOARD_URL}/api/saved_objects/index-pattern/wazuh-alerts-*")"
        case "${code}" in
          200) log "Dashboard: removed the stock wazuh-alerts-* index pattern (no template covers it now)." ;;
          404) ;;
          *)   warn "removing the stock wazuh-alerts-* index pattern returned HTTP ${code}";;
        esac
      fi
    else
      warn "No indexer password — index pattern not created now. The Wazuh app's health"
      warn "check creates ${ALERTS_PATTERN} on first login; set the default index under"
      warn "Dashboard management > Index patterns if Discover still opens on another one."
    fi
  fi
else
  log "No ${WAZUH_APP_CONF} on this host — dashboard steps skipped (not the dashboard node)."
fi

# Remember the answers for re-runs / the other nodes of a distributed install.
mkdir -p "$(dirname "${STATE_FILE}")"
cat > "${STATE_FILE}" <<EOF
INDEX_PREFIX=${INDEX_PREFIX}
INDEX_SHARDS=${INDEX_SHARDS}
INDEX_REPLICAS=${INDEX_REPLICAS}
EOF
chmod 644 "${STATE_FILE}"

log "Done. New alerts land in ${ALERTS_PREFIX}$(date +%Y.%m.%d) (${INDEX_SHARDS}p/${INDEX_REPLICAS}r); dashboard pattern ${ALERTS_PATTERN}."
