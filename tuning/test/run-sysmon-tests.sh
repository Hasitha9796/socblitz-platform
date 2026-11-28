#!/usr/bin/env bash
# End-to-end tests for socblitz-sysmon-tuning.xml against the RUNNING manager, using
# synthetic events (see inject-winevt.py). Run as root; alerts land under
# computer names SocBlitz-S-<pid>-<n>.
set -uo pipefail
cd "$(dirname "$0")"
INJ=./inject-winevt.py; ALERTS=/var/ossec/logs/alerts/alerts.json
SYS="--channel Microsoft-Windows-Sysmon/Operational"
RUN=$$; PASS=0; FAIL=0
C() { echo "SocBlitz-S-${RUN}-$1"; }

$INJ 1 $SYS --computer "$(C 1)" -d 'Image=C:\Windows\System32\notepad.exe' -d 'CommandLine=notepad.exe a.txt' \
  -d 'User=CORP\alice' -d 'ParentImage=C:\Windows\explorer.exe' -d 'ParentCommandLine=explorer.exe' -d OriginalFileName=NOTEPAD.EXE
# Stock detection (level > 3) must win over the visibility rule
$INJ 1 $SYS --computer "$(C 2)" -d 'Image=C:\Windows\System32\cmd.exe' -d 'CommandLine=cmd.exe /c whoami' \
  -d 'User=CORP\alice' -d 'ParentImage=C:\Windows\System32\wscript.exe' -d 'ParentCommandLine=wscript.exe a.vbs' -d OriginalFileName=Cmd.Exe
$INJ 4 $SYS --computer "$(C 3)" -d State=Started -d Version=15.22 -d SchemaVersion=4.91
$INJ 4 $SYS --computer "$(C 4)" -d State=Stopped
$INJ 901 --channel Application --provider "SocBlitz Agent" --level 3 --computer "$(C 5)" --message "Sysmon deployment failed: download failed"
# Other Application warnings must not match 101010
$INJ 901 --channel Application --provider "Other App" --level 3 --computer "$(C 6)"
sleep 6

# expect <n> <regex over the rule ids of that computer, joined by spaces> <label>
expect() {
  local got
  got="$(grep "\"computer\":\"$(C "$1")\"" "$ALERTS" | python3 -c '
import sys, json
print(" ".join(json.loads(l)["rule"]["id"] for l in sys.stdin) or "none")')"
  if [[ "${got}" =~ $2 ]]; then PASS=$((PASS+1)); printf '  PASS  %-52s %s\n' "$3" "${got}"
  else FAIL=$((FAIL+1)); printf '  FAIL  %-52s got %s, wanted %s\n' "$3" "${got}" "$2"; fi
}
expect 1 '^101000$'         'ordinary process start is visible'
expect 2 '^(92[0-9]{3})$'   'stock detection replaces the visibility alert'
expect 3 '^101001$'         'Sysmon started'
expect 4 '^101002$'         'Sysmon stopped'
expect 5 '^101010$'         'deployment failure'
expect 6 '^none$'           'unrelated Application warning ignored'
echo "${PASS} passed, ${FAIL} failed"
[[ ${FAIL} -eq 0 ]]
