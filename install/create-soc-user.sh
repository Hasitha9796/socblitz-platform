#!/usr/bin/env bash
#
# Creates a dashboard user for a SOC analyst who may EDIT cases, USE the
# forensics app, and only READ everything else (alerts, agents, rules,
# SocBlitz Agents endpoint management...). Run on a node holding the indexer admin
# certificate and the dashboard's wazuh.yml (single-node install: this box).
#
# Three layers are involved and all three are configured here:
#   1. OpenSearch Security (indexer): internal user + role <user>_role
#        cluster  read-only composite ops
#        index    *                                   read
#                 wazuh-case-management-{cases,counter,notifications}  crud
#        tenant   global_tenant read
#      (case management writes with the caller's session, so this is what
#       makes cases editable; settings/webhooks stay read-only)
#   2. Wazuh API RBAC: rule "<user>-readonly" {FIND: {user_name: <user>}}
#      attached to the built-in `readonly` role. wazuh.yml has run_as: true,
#      so the Wazuh app impersonates the dashboard user; without a mapping
#      the user would have NO API permissions (or, with run_as off, admin).
#   3. SocBlitz Agents plugin: its socblitz_agents.writeRoles (default ["all_access"])
#      does not include <user>_role, so the app is read-only there.
#      The forensics app has no write gate: anyone who can open it can use it.
#
# Usage:  sudo ./create-soc-user.sh <username> [password]
#         (no password -> one is generated and printed ONCE)
set -euo pipefail

USER_NAME="${1:?usage: $0 <username> [password]}"
PASS="${2:-$(python3 -c 'import secrets,string; a=string.ascii_letters+string.digits; print("Sd-"+"".join(secrets.choice(a) for _ in range(16)))')}"
ROLE="${USER_NAME//-/_}_role"
IDX="https://127.0.0.1:9200"
CERT=(--cert /etc/wazuh-indexer/certs/admin.pem --key /etc/wazuh-indexer/certs/admin-key.pem)
WAZUH_YML="${WAZUH_YML:-/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml}"
log() { echo "[soc-user] $*"; }
die() { echo "[soc-user] ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "run as root (needs the indexer admin cert and wazuh.yml)"
[[ -r /etc/wazuh-indexer/certs/admin-key.pem ]] || die "indexer admin certificate not found on this host"
[[ "${USER_NAME}" =~ ^[a-z0-9][a-z0-9._-]{1,63}$ ]] || die "username must be lowercase [a-z0-9._-]"

sec() { # <method> <path> [json]
  curl -sk "${CERT[@]}" -H 'Content-Type: application/json' -X "$1" "${IDX}/_plugins/_security/api/$2" ${3:+-d "$3"}; echo
}

# 1. OpenSearch Security
log "role ${ROLE}"
sec PUT "roles/${ROLE}" '{
  "description": "SOC analyst: read everything, edit cases, use forensics",
  "cluster_permissions": ["cluster_composite_ops_ro", "cluster:monitor/health", "cluster:monitor/state", "cluster:monitor/main"],
  "index_permissions": [
    { "index_patterns": ["*"], "allowed_actions": ["read", "indices:monitor/settings/get", "indices:admin/get", "indices:admin/aliases/get"] },
    { "index_patterns": ["wazuh-case-management-cases", "wazuh-case-management-counter", "wazuh-case-management-notifications"], "allowed_actions": ["crud"] }
  ],
  "tenant_permissions": [ { "tenant_patterns": ["global_tenant"], "allowed_actions": ["kibana_all_read"] } ]
}'
log "user ${USER_NAME}"
python3 -c 'import json,sys; print(json.dumps({"password": sys.argv[1], "backend_roles": [], "attributes": {"purpose": "SOC analyst: read-only + case editing + forensics"}}))' "${PASS}" \
  | curl -sk "${CERT[@]}" -H 'Content-Type: application/json' -X PUT "${IDX}/_plugins/_security/api/internalusers/${USER_NAME}" -d @-; echo
sec PUT "rolesmapping/${ROLE}" "{\"users\":[\"${USER_NAME}\"]}"

# 2. Wazuh API RBAC (through the API user the dashboard already uses)
log "Wazuh RBAC: map ${USER_NAME} -> readonly"
/var/ossec/framework/python/bin/python3 - "${USER_NAME}" "${WAZUH_YML}" <<'PY'
import base64, json, ssl, sys, urllib.request, yaml
user, yml = sys.argv[1], sys.argv[2]
h = list(yaml.safe_load(open(yml))['hosts'][0].values())[0]
base = f"{h['url']}:{h['port']}"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def call(method, path, body=None, token=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None)
    req.add_header('Content-Type', 'application/json')
    req.add_header('Authorization', f'Bearer {token}' if token else 'Basic ' + base64.b64encode(f"{h['username']}:{h['password']}".encode()).decode())
    try:
        with urllib.request.urlopen(req, context=ctx) as r: return r.status, json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b'{}')
st, t = call('POST', '/security/user/authenticate'); assert st == 200, t
tok = t['data']['token']
st, r = call('GET', '/security/roles', token=tok)
ro = next(x for x in r['data']['affected_items'] if x['name'] == 'readonly')
st, r = call('GET', '/security/rules', token=tok)
name = f'{user}-readonly'
rule = next((x for x in r['data']['affected_items'] if x['name'] == name), None)
if not rule:
    st, r = call('POST', '/security/rules', {'name': name, 'rule': {'FIND': {'user_name': user}}}, token=tok); assert st == 200, r
    rule = r['data']['affected_items'][0]
if rule['id'] not in ro.get('rules', []):
    st, r = call('POST', f"/security/roles/{ro['id']}/rules?rule_ids={rule['id']}", token=tok); assert st == 200, r
print(f"[soc-user] rule {name} (id {rule['id']}) attached to role readonly (id {ro['id']})")
PY

log "done. Login: ${USER_NAME} / ${PASS}   (change it at first login: Security → Internal users)"
