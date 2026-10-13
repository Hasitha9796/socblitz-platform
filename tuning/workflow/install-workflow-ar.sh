#!/usr/bin/env bash
#
# Registers the active-response commands the socblitzWorkflow dashboard plugin
# calls through the Wazuh API (PUT /active-response).
#
# Why: on 4.x the API only accepts a command that is listed in
# etc/shared/ar.conf, and ar.conf is generated from <active-response> blocks -
# a stock install has none, so "firewall-drop" is rejected (error 1652). Each
# block below points at rule 100419, which never matches, so NOTHING fires
# automatically; it only makes "<command><timeout>" (e.g. firewall-drop3600)
# a valid API command whose undo the agent schedules itself after the timeout.
#
#   firewall-drop{600,3600,86400}    Linux/macOS IP block
#   netsh{600,3600,86400}            Windows IP block
#   host-deny{600,3600,86400}        /etc/hosts.deny
#   disable-account{600,3600,86400}  Linux account lock (timed)
#   permanent variants are sent as "!<script>" and need no registration
#   + firewall-drop on the MANAGER for rules 100420/100421/100422 (10 min / 1 h /
#     24 h): the API can't target agent 000, so the plugin raises an event instead
#
# Idempotent (managed block between markers). Needs socblitz-workflow-tuning.xml
# (rule 100419) - runs apply-tuning.sh --no-restart first.
#
# Usage: sudo ./install-workflow-ar.sh [--remove]

set -euo pipefail
OSSEC=/var/ossec
CONF="${OSSEC}/etc/ossec.conf"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BEGIN='<!-- BEGIN socblitz-workflow active responses (managed by tuning/workflow/install-workflow-ar.sh) -->'
END='<!-- END socblitz-workflow active responses -->'
log() { echo "[socblitz-workflow-ar] $*"; }
die() { echo "[socblitz-workflow-ar] ERROR: $*" >&2; exit 1; }
[[ $EUID -eq 0 ]] || die "Run as root (sudo)."
[[ -x "${OSSEC}/bin/wazuh-analysisd" ]] || die "Not a Wazuh manager node."

if [[ "${1:-}" != "--remove" ]]; then
  "${HERE}/../apply-tuning.sh" --no-restart
fi

cp -a "${CONF}" "${CONF}.socblitz-workflow-ar.bak"
python3 -I - "${CONF}" "${BEGIN}" "${END}" "${1:-}" <<'PY'
import sys, re
conf, begin, end, mode = sys.argv[1:5]
s = open(conf).read()
s = re.sub(r'\n?[ \t]*' + re.escape(begin) + r'.*?' + re.escape(end) + r'[ \t]*\n?', '\n', s, flags=re.S)
if mode != '--remove':
    blocks = []
    for cmd in ('firewall-drop', 'netsh', 'host-deny', 'disable-account'):
        for t in (600, 3600, 86400):
            blocks.append(f'''  <active-response>
    <disabled>no</disabled>
    <command>{cmd}</command>
    <location>local</location>
    <rules_id>100419</rules_id>
    <timeout>{t}</timeout>
  </active-response>''')
    for rid, t in ((100420, 600), (100421, 3600), (100422, 86400)):
        blocks.append(f'''  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>server</location>
    <rules_id>{rid}</rules_id>
    <timeout>{t}</timeout>
  </active-response>''')
    managed = f'\n<ossec_config>\n  {begin}\n' + '\n'.join(blocks) + f'\n  {end}\n</ossec_config>\n'
    # its own <ossec_config> section, appended (ossec.conf allows several)
    s = s.rstrip('\n') + '\n' + managed
# drop an empty <ossec_config> left behind by --remove
s = re.sub(r'\n<ossec_config>\s*</ossec_config>\n?', '\n', s)
open(conf, 'w').write(s)
PY

if ! "${OSSEC}/bin/wazuh-analysisd" -t >/dev/null 2>&1; then
  cp -f "${CONF}.socblitz-workflow-ar.bak" "${CONF}"
  "${OSSEC}/bin/wazuh-analysisd" -t 2>&1 | grep -iE "error|critical" | head -5 >&2
  die "Configuration rejected - ossec.conf restored, manager not restarted."
fi
log "Restarting wazuh-manager"
systemctl restart wazuh-manager
sleep 8
systemctl is-active --quiet wazuh-manager || { cp -f "${CONF}.socblitz-workflow-ar.bak" "${CONF}"; systemctl restart wazuh-manager; die "manager failed to start - ossec.conf restored"; }
if [[ "${1:-}" == "--remove" ]]; then
  log "Removed. ar.conf now: $(grep -c . ${OSSEC}/etc/shared/ar.conf) entries"
else
  log "ar.conf now offers: $(grep -oE '^(firewall-drop|netsh|host-deny|disable-account)[0-9]+' ${OSSEC}/etc/shared/ar.conf | sort -u | paste -sd' ')"
  log "Agents pick up the new ar.conf with their next shared-config sync (a few minutes)."
fi
