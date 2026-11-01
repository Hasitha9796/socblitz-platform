#!/usr/bin/env bash
#
# Switches on the AI Analyst (socblitzAnalyst) after an install: stores the
# Anthropic API key, model and mode through the plugin's own settings API,
# after the plugin has checked that the key works. The analyst ships
# disabled; without this (or the Settings page) it never triages anything.
#
# Runs on the DASHBOARD host (all-in-one: the only host). Talks to the
# dashboard as the indexer admin user, like apply-socblitz-branding.sh.
#
#   ANTHROPIC_API_KEY  key (asked for, hidden, if unset; blank = skip)
#   ANALYST_MODEL      claude-opus-5-5 | claude-sonnet-5-5 | claude-haiku-5-5
#                      (default: keep the plugin's current model)
#   ANALYST_MODE       shadow (default: decide and record only) | active
#                      (close FPs, open cases, email clients)
#   WAZUH_DASHBOARD_USER / WAZUH_DASHBOARD_PASSWORD   (default user admin)
#   DASHBOARD_URL      default https://localhost:443
#
# Nothing is saved when the key test fails. Client mapping (Clients tab) and
# SMTP (Case Management > Settings) stay manual: they are per-customer.
#
# Usage: sudo ./configure-ai-analyst.sh

set -euo pipefail

DASHBOARD_URL="${DASHBOARD_URL:-https://localhost:443}"
USER="${WAZUH_DASHBOARD_USER:-admin}"
PASS="${WAZUH_DASHBOARD_PASSWORD:-}"
MODE="${ANALYST_MODE:-shadow}"
MODEL="${ANALYST_MODEL:-}"
KEY="${ANTHROPIC_API_KEY:-}"
API="${DASHBOARD_URL}/api/socblitz_analyst"

log()  { echo "[socblitz-ai-analyst] $*"; }
warn() { echo "[socblitz-ai-analyst] WARNING: $*" >&2; }
die()  { echo "[socblitz-ai-analyst] ERROR: $*" >&2; exit 1; }

[[ "${MODE}" == "shadow" || "${MODE}" == "active" ]] || die "ANALYST_MODE must be shadow or active."
case "${MODEL}" in ""|claude-opus-5-5|claude-sonnet-5-5|claude-haiku-5-5) ;; *) die "Unknown ANALYST_MODEL ${MODEL}." ;; esac

if [[ -z "${KEY}" && -t 0 ]]; then
  read -rsp "Anthropic API key for the AI Analyst (blank to configure it later in the dashboard): " KEY
  echo
fi
if [[ -z "${KEY}" ]]; then
  log "No API key given - AI Analyst left disabled. Set it later in AI Analyst > Settings."
  exit 0
fi
if [[ -z "${PASS}" && -t 0 ]]; then
  read -rsp "Dashboard '${USER}' password: " PASS
  echo
fi
[[ -n "${PASS}" ]] || die "WAZUH_DASHBOARD_PASSWORD not set and no terminal to ask on."

OUT="$(mktemp)"; trap 'rm -f "${OUT}"' EXIT
call() { # call <method> <path> [json-body] -> http code, body in ${OUT}
  curl -sk -u "${USER}:${PASS}" -X "$1" "${API}$2" \
       -H "osd-xsrf: true" -H "content-type: application/json" \
       ${3:+--data-binary @-} -o "${OUT}" -w "%{http_code}" <<<"${3:-}"
}
# JSON built by python so a key with odd characters can't break the quoting.
json() { python3 -I -c 'import json,sys; a=sys.argv[1:]; print(json.dumps({a[i]: (a[i+1] == "true" if a[i+1] in ("true","false") else a[i+1]) for i in range(0,len(a),2) if a[i+1] != ""}))' "$@"; }

log "Waiting for the dashboard and the AI Analyst plugin at ${DASHBOARD_URL}"
for _ in $(seq 1 60); do
  code="$(call GET /settings || true)"
  [[ "${code}" == "200" ]] && break
  [[ "${code}" == "401" || "${code}" == "403" ]] && die "Dashboard rejected '${USER}' (HTTP ${code})."
  sleep 5
done
[[ "${code}" == "200" ]] || die "AI Analyst API not reachable (HTTP ${code}). Is socblitzAnalyst installed and the dashboard up?"

log "Testing the API key${MODEL:+ with ${MODEL}}"
code="$(call POST /settings/test-model "$(json anthropic_api_key "${KEY}" model "${MODEL}")" || true)"
if [[ "${code}" != "200" ]] || ! python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("ok") else 1)' "${OUT}"; then
  err="$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("error") or d.get("message") or d)' "${OUT}" 2>/dev/null || cat "${OUT}")"
  die "Key test failed (HTTP ${code}): ${err} - nothing saved. Check the key and that this host can reach api.anthropic.com."
fi

code="$(call PUT /settings "$(json anthropic_api_key "${KEY}" model "${MODEL}" mode "${MODE}" enabled true)" || true)"
[[ "${code}" == "200" ]] || die "Saving the settings failed (HTTP ${code}): $(cat "${OUT}")"
log "AI Analyst enabled in ${MODE} mode${MODEL:+ with ${MODEL}}."
[[ "${MODE}" == "shadow" ]] && log "Shadow mode records decisions only; switch to active in AI Analyst > Settings once they match your analysts."
log "Still manual: map agents to clients (AI Analyst > Clients) and set SMTP (Case Management > Settings) for client emails."
