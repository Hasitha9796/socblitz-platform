#!/usr/bin/env bash
#
# Keeps high-volume, per-attempt alerts out of the dashboard without touching
# detection. Adds a tagged "drop" processor (right after JSON parsing) to the
# Wazuh filebeat alerts ingest pipeline for the rule IDs in drop-rule-ids.txt.
#
# Why at index time and not in the rules: those atoms feed frequency rules
# (60204, 5712, 100010) and the GeoIP integration, which reads alerts.json -
# demoting them below log_alert_level would silently kill those detections.
#
# Patches BOTH the module file (so a filebeat pipeline reload keeps it) and the
# live pipeline in the indexer. Idempotent. A wazuh/filebeat module upgrade
# replaces pipeline.json - just re-run this.
#
# Usage:  sudo ./apply-index-filter.sh            apply / update the list
#         sudo ./apply-index-filter.sh --remove   take the filter out
#
# Runs on the node with Filebeat (the manager). It talks to the indexer with
# the admin certificate: on all-in-one installs that is already in
# /etc/wazuh-indexer/certs. On a split install, extract root-ca.pem, admin.pem
# and admin-key.pem from wazuh-install-files.tar and point at them:
#   INDEXER_URL=https://<indexer>:9200 CERTS_DIR=/root/admin-certs sudo -E ./apply-index-filter.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIST="${SCRIPT_DIR}/drop-rule-ids.txt"
PIPE_FILE="/usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json"
CERTS="${CERTS_DIR:-/etc/wazuh-indexer/certs}"
INDEXER="${INDEXER_URL:-https://127.0.0.1:9200}"
MODE="apply"; [[ "${1:-}" == "--remove" ]] && MODE="remove"

log() { echo "[socblitz-index-filter] $*"; }
die() { echo "[socblitz-index-filter] ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Run this as root (sudo)."
[[ -f "${PIPE_FILE}" ]] || die "${PIPE_FILE} not found - is filebeat's wazuh module installed?"
for f in root-ca.pem admin.pem admin-key.pem; do
  [[ -r "${CERTS}/${f}" ]] || die "${CERTS}/${f} not found - set CERTS_DIR to a folder with the indexer admin certificate (see header)."
done

curl_ix() { curl -sS --fail-with-body --cacert "${CERTS}/root-ca.pem" --cert "${CERTS}/admin.pem" --key "${CERTS}/admin-key.pem" -H 'Content-Type: application/json' "$@"; }

PIPE_ID="$(curl_ix "${INDEXER}/_ingest/pipeline/*wazuh-alerts-pipeline" | python3 -I -c 'import json,sys; print(next(iter(json.load(sys.stdin))))')"
[[ -n "${PIPE_ID}" ]] || die "wazuh alerts pipeline not found in the indexer"

[[ -f "${PIPE_FILE}.socblitz-orig" ]] || cp -a "${PIPE_FILE}" "${PIPE_FILE}.socblitz-orig"

NEW="$(mktemp)"; trap 'rm -f "${NEW}"' EXIT
python3 -I - "${PIPE_FILE}" "${LIST}" "${MODE}" > "${NEW}" <<'PY'
import json, sys
pipe_file, list_file, mode = sys.argv[1:4]
pipe = json.load(open(pipe_file))
procs = [p for p in pipe["processors"] if p.get("drop", {}).get("tag") != "socblitz-noise-filter"]
if mode == "apply":
    ids = []
    for line in open(list_file):
        tok = line.split("#", 1)[0].strip()
        if tok:
            if not tok.isdigit():
                sys.exit(f"bad rule id in {list_file}: {tok!r}")
            ids.append(tok)
    if ids:
        cond = ("ctx.rule != null && ctx.rule.level != null && ctx.rule.level <= 8 && "
                "[%s].contains(ctx.rule.id)" % ", ".join("'%s'" % i for i in ids))
        procs.insert(1, {"drop": {"tag": "socblitz-noise-filter", "if": cond}})
pipe["processors"] = procs
print(json.dumps(pipe, indent=2))
PY

curl_ix -X PUT "${INDEXER}/_ingest/pipeline/${PIPE_ID}" --data-binary @"${NEW}" >/dev/null
install -m 0644 "${NEW}" "${PIPE_FILE}"
if [[ "${MODE}" == "apply" ]]; then
  log "Pipeline ${PIPE_ID} now drops: $(grep -oE '^[0-9]+' "${LIST}" | paste -sd' ')"
else
  log "Filter removed from ${PIPE_ID}."
fi
