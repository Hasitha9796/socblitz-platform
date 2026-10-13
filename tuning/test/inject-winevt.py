#!/usr/bin/env python3
"""
Inject synthetic Windows event-channel events into the local Wazuh manager,
exactly as an agent would deliver them, so Windows rules can be tested on the
real engine (wazuh-logtest cannot decode event-channel input: it bypasses
DecodeWinevt, which turns the agent's XML into win.system.* / win.eventdata.*).

Run as root on the manager. Events show up as alerts of agent 000 with the
computer name you pass (default SB-RULETEST), so they are easy to find and
delete afterwards:

  ./inject-winevt.py 4624 --channel Security --audit success \
      -d TargetUserName=bob -d LogonType=10 -d IpAddress=203.0.113.50

  ./inject-winevt.py 7045 --channel System --provider "Service Control Manager" \
      --level 4 -d ServiceName=PSEXESVC -d ImagePath='%SystemRoot%\\PSEXESVC.exe'

--audit success|failure sets Level=0 and the matching Keywords, which is how
the decoder derives AUDIT_SUCCESS / AUDIT_FAILURE for the Security channel.
--level 1..5 (critical..verbose) is for every other channel.
"""
import argparse, json, socket, sys, datetime
from xml.sax.saxutils import escape

SOCK = "/var/ossec/queue/sockets/queue"
WIN_EVT_MQ = "f"

p = argparse.ArgumentParser()
p.add_argument("event_id")
p.add_argument("--channel", default="Security")
p.add_argument("--provider", default=None)
p.add_argument("--computer", default="SB-RULETEST")
p.add_argument("--audit", choices=["success", "failure"])
p.add_argument("--level", type=int, default=4)
p.add_argument("-d", "--data", action="append", default=[], help="Name=value EventData item")
p.add_argument("--message", default="synthetic test event")
p.add_argument("--print", action="store_true", help="print the message instead of sending")
a = p.parse_args()

provider = a.provider or {
    "Security": "Microsoft-Windows-Security-Auditing",
    "System": "Service Control Manager",
    "Microsoft-Windows-PowerShell/Operational": "Microsoft-Windows-PowerShell",
    "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon",
}.get(a.channel, "SocBlitz-Test")

if a.audit:
    level, keywords = "0", "0x8020000000000000" if a.audit == "success" else "0x8010000000000000"
else:
    level, keywords = str(a.level), "0x8000000000000000"

now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
data = "".join(
    f"<Data Name='{escape(k)}'>{escape(v)}</Data>"
    for k, v in (item.split("=", 1) for item in a.data)
)
xml = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
    f"<System><Provider Name='{escape(provider)}'/>"
    f"<EventID>{a.event_id}</EventID><Version>0</Version><Level>{level}</Level>"
    f"<Task>0</Task><Opcode>0</Opcode><Keywords>{keywords}</Keywords>"
    f"<TimeCreated SystemTime='{now}'/><EventRecordID>1</EventRecordID>"
    "<Correlation/><Execution ProcessID='4' ThreadID='8'/>"
    f"<Channel>{escape(a.channel)}</Channel><Computer>{escape(a.computer)}</Computer>"
    "<Security/></System>"
    f"<EventData>{data}</EventData></Event>"
)
msg = f"{WIN_EVT_MQ}:EventChannel:" + json.dumps({"Event": xml, "Message": a.message})
if a.print:
    print(msg); sys.exit(0)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect(SOCK)
s.send(msg.encode())
s.close()
