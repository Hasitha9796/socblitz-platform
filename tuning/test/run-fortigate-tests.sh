#!/usr/bin/env bash
# Runs fortigate-samples.log through wazuh-logtest (one session, so the
# frequency/timeframe rules see the whole sequence) and checks the rule that
# fired for each line. FortiGate logs are plain syslog, so logtest is
# faithful here - no injection needed.   sudo ./run-fortigate-tests.sh
set -uo pipefail
cd "$(dirname "$0")"
OUT="$(mktemp)"; trap 'rm -f "$OUT"' EXIT
/var/ossec/bin/wazuh-logtest < fortigate-samples.log > "$OUT" 2>&1
python3 - "$OUT" <<'PY'
import re,sys
txt=open(sys.argv[1]).read()
fired=[]
for b in txt.split('**Phase 1')[1:]:
    p3=b.split('**Phase 3')[1] if '**Phase 3' in b else ''
    rid=re.search(r"id: '(\d+)'",p3); lvl=re.search(r"level: '(\d+)'",p3)
    fired.append((rid.group(1) if rid else '-', lvl.group(1) if lvl else '-'))
# (line number, expected rule regex, expected level, label)
exp=[
 (1,'81618','1','traffic accept -> telemetry'),
 (2,'81618','1','traffic deny inbound -> telemetry'),
 (3,'81606','4','admin login failed (control)'),
 (4,'81626','3','admin login success from LAN (control)'),
 (5,'81614','4','SSL VPN login fail (control)'),
 (6,'81622','3','SSL VPN tunnel up (control)'),
 (7,'100210','8','IPS critical DROPPED -> 8'),
 (8,'100207','12','IPS critical DETECTED (not blocked) -> 12'),
 (9,'81639','6','virus blocked (control)'),
 (10,'100213','10','web filter blocked Malicious Websites -> 10'),
 (11,'81644','3','web filter blocked Social Networking -> 3 (was 6)'),
 (12,'100216','10','DNS filter blocked botnet domain -> 10 (was no rule)'),
 (13,'81634','3','app-ctrl blocked Dailymotion -> 3 (was 5)'),
 (14,'81633','1','app-ctrl pass HTTPS.BROWSER -> 1 (was 3)'),
 (15,'100218','12','app-ctrl Botnet app ALLOWED -> 12 (was 3)'),
 (16,'100221','6','firewall.policy edited -> 6'),
 (17,'100220','10','system.admin account added -> 10'),
 (18,'100223','7','device rebooted -> 7 (was no rule)'),
 (19,'100222','10','conserve mode -> 10 (was no rule)'),
 (20,'81643','3','SSL fatal alert -> 3 (was 7)'),
 (21,'100224','8','interface wan1 DOWN -> 8 (was no rule)'),
 (22,'100200','12','admin login from PUBLIC address -> 12'),
 (32,'100201','10','10th admin login failure from one client -> 10'),
 (33,'100012|100202','12','admin login success after failures -> 12'),
 (39,'100204','10','6th SSL VPN failure, 6 different users -> spraying 10'),
 (44,'100203','11','SSL VPN failures keep coming (11th) -> brute force 11'),
 (45,'100205','12','SSL VPN tunnel up after failures -> 12'),
 (46,'100212','12','virus PASSED through -> 12'),
 (47,'100215','12','Malicious Websites category PASSED -> 12'),
 (48,'100214','7','web filter blocked Proxy Avoidance -> 7'),
 (49,'100217','3','DNS filter blocked Social Networking -> 3'),
 (50,'100219','8','app-ctrl Botnet app blocked -> 8'),
 (51,'100209','4','IPS low severity detected -> 4 (was 11)'),
 (52,'81616','2','admin logout -> 2 (was 4)'),
 (53,'100225','3','interface UP -> 3'),
 (74,'100227','8','21 denied connections, 21 ports, one source -> port scan 8'),
]
ok=0;bad=0
for ln,rid,lvl,label in exp:
    got=fired[ln-1] if ln-1 < len(fired) else ('?','?')
    if re.fullmatch(rid,got[0]) and got[1]==lvl: ok+=1; print(f"  PASS  line {ln:2}  {label:58} {got[0]}(L{got[1]})")
    else: bad+=1; print(f"  FAIL  line {ln:2}  {label:58} got {got[0]}(L{got[1]}) wanted {rid}(L{lvl})")
print(f"\n== {ok} passed, {bad} failed ==")
sys.exit(1 if bad else 0)
PY
