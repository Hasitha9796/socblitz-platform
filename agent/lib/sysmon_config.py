#!/usr/bin/env python3
"""
Generates payload/sysmon/socblitz-sysmon-config.xml from a pinned sysmon-modular
release (MIT, Olaf Hartong). The result is committed, so package builds need
no network; run this only to move to a newer upstream release.

    sysmon_config.py <sysmonconfig-15.21.xml> <out.xml> <release tag>

Upstream's "balanced" profile logs only process starts that match a list of
suspicious patterns. SocBlitz wants every process start, so:

  ProcessCreate   the include group is dropped: all starts are logged except
                  upstream's exclude list. Sysmon RuleName (ATT&CK) tags on
                  EID 1 go with it; no Wazuh rule reads them.
  DnsQuery        switched off. It is the noisiest channel and no stock rule
                  does anything with EID 22.
  HashAlgorithms  md5,sha256,imphash instead of *: md5 feeds the
                  malware-hashes CDB list, and SHA1 adds cost and no rule.
  Exclusions      TUNING below, plus dropping upstream's ProcessCreate excludes
                  that match on a bare file name (LOOSE_PROCESS_EXCLUDES).

How TUNING was chosen: from 40,000 real events on a Windows Server 2022 domain
controller (2026-11-07), replayed with lib/sysmon_replay.py. Every entry pairs
the actor with the specific activity, so the same action by another process is
still logged. Nothing here may hide what a stock detection in 0800-0950
matches; check with the replay tool and tuning/test/run-sysmon-tests.sh.
"""
import sys
import xml.etree.ElementTree as ET

MIN_INCLUDES = 100   # guards against an upstream restructure silently changing the result

SYS32 = 'C:\\Windows\\System32\\'
SPLASHTOP = 'C:\\Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\'
SYSWOW = 'C:\\Windows\\SysWOW64\\'
AGENT = 'C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe'
DEFENDER = 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\'

# (Sysmon event, [(field, condition, value), ...]). Several conditions = all must match.
TUNING = [
    # Process starts: scheduled and per-console churn from fixed Microsoft paths
    ('ProcessCreate', [('Image', 'is', SYS32 + 'conhost.exe'), ('CommandLine', 'contains', '0xffffffff -ForceV1')]),
    ('ProcessCreate', [('Image', 'is', SYS32 + 'svchost.exe'), ('ParentImage', 'is', SYS32 + 'services.exe')]),
    ('ProcessCreate', [('Image', 'is', SYS32 + 'wbem\\WmiPrvSE.exe'), ('ParentImage', 'is', SYS32 + 'svchost.exe'),
                       ('CommandLine', 'contains', 'wmiprvse.exe'), ('CommandLine', 'contains', '-Embedding')]),
    ('ProcessCreate', [('Image', 'is', SYS32 + 'SearchIndexer.exe'), ('ParentImage', 'is', SYS32 + 'services.exe')]),
    ('ProcessCreate', [('Image', 'is', SYS32 + 'SearchProtocolHost.exe'), ('ParentImage', 'is', SYS32 + 'SearchIndexer.exe')]),
    ('ProcessCreate', [('Image', 'is', SYS32 + 'SearchFilterHost.exe'), ('ParentImage', 'is', SYS32 + 'SearchIndexer.exe')]),
    # Windows OpenSSH starts sshd per connection; logins are in the Security log
    ('ProcessCreate', [('Image', 'is', SYS32 + 'OpenSSH\\sshd.exe'), ('ParentImage', 'is', SYS32 + 'OpenSSH\\sshd.exe')]),
    # Updaters and backup, exact scheduled command only
    ('ProcessCreate', [('Image', 'is', 'C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate.exe'),
                       ('CommandLine', 'end with', '/ua /installsource scheduler')]),
    ('ProcessCreate', [('Image', 'is', 'C:\\Program Files (x86)\\BraveSoftware\\Update\\BraveUpdate.exe'),
                       ('CommandLine', 'end with', '/ua /installsource scheduler')]),
    ('ProcessCreate', [('ParentImage', 'is', 'C:\\Program Files (x86)\\Common Files\\Acronis\\Schedule2\\schedul2.exe'),
                       ('CommandLine', 'contains', 'Acronis\\Agent\\bin/adp-rest-util.bat')]),
    ('ProcessCreate', [('Image', 'is', SYSWOW + 'SecEdit.exe'), ('ParentImage', 'is', SYSWOW + 'WindowsPowerShell\\v1.0\\powershell.exe'),
                       ('CommandLine', 'contains', '/export /cfg'), ('CommandLine', 'contains', 'secpol.cfg')]),
    # Splashtop polls its bundled osquery, and Acronis polls arp, every few minutes
    ('ProcessCreate', [('ParentImage', 'is', SPLASHTOP + 'SRAgent.exe'), ('Image', 'is', SPLASHTOP + 'osqueryi.exe')]),
    ('ProcessCreate', [('ParentImage', 'is', SPLASHTOP + 'osqueryi.exe'), ('Image', 'begin with', SPLASHTOP + 'extensions\\')]),
    ('ProcessCreate', [('ParentImage', 'is', 'C:\\Program Files\\Common Files\\Acronis\\Agent\\bin\\device-sense.exe'), ('Image', 'is', SYS32 + 'ARP.EXE')]),
    # The agent's own SCA and inventory commands. Active responses stay visible.
    ('ProcessCreate', [('ParentImage', 'is', AGENT), ('CommandLine', 'excludes', 'active-response')]),

    # Inbound logon services: per-connection, no rule reads them, and the logon
    # itself arrives through the Security log. Outbound stays logged.
    ('NetworkConnect', [('Image', 'is', 'System'), ('DestinationPort', 'is', '5985'), ('Initiated', 'is', 'false')]),
    ('NetworkConnect', [('Image', 'is', SYS32 + 'OpenSSH\\sshd.exe'), ('DestinationPort', 'is', '22'), ('Initiated', 'is', 'false')]),
    ('NetworkConnect', [('Image', 'is', SYS32 + 'svchost.exe'), ('DestinationPort', 'is', '5985'), ('DestinationIp', 'is', '0:0:0:0:0:0:0:1')]),
    # mDNS
    ('NetworkConnect', [('Image', 'is', SYS32 + 'svchost.exe'), ('DestinationPort', 'is', '5353'), ('Protocol', 'is', 'udp')]),
    ('NetworkConnect', [('Image', 'is', 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'),
                        ('DestinationPort', 'is', '5353'), ('Protocol', 'is', 'udp')]),
    ('NetworkConnect', [('Image', 'begin with', DEFENDER), ('Image', 'end with', '\\MpDefenderCoreService.exe'), ('DestinationPort', 'is', '443')]),

    ('PipeEvent', [('Image', 'is', SYS32 + 'OpenSSH\\sshd.exe'), ('PipeName', 'begin with', '\\W32PosixPipe.')]),
    ('PipeEvent', [('Image', 'begin with', 'C:\\Program Files (x86)\\Splashtop\\Splashtop Remote\\Server\\'), ('PipeName', 'begin with', '\\shell.em')]),

    ('FileCreate', [('Image', 'is', SYS32 + 'svchost.exe'), ('TargetFilename', 'begin with', 'C:\\Windows\\ServiceState\\EventLog\\Data\\lastalive')]),
    ('FileCreate', [('Image', 'is', 'System'), ('TargetFilename', 'begin with', SYS32 + 'LogFiles\\WMI\\RtBackup\\')]),
    ('FileCreate', [('Image', 'is', SYS32 + 'svchost.exe'), ('TargetFilename', 'is', 'C:\\Windows\\WindowsUpdate.log')]),
    ('FileCreate', [('Image', 'end with', '\\WindowsPowerShell\\v1.0\\powershell.exe'), ('TargetFilename', 'contains', '\\StartupProfileData-')]),

    # PowerShell writes this harmless probe on every start, and stock rule 92205
    # scores it level 9. Upstream's exclusions miss C:\\Windows\\SystemTemp.
    ('FileCreate', [('Image', 'end with', '\\WindowsPowerShell\\v1.0\\powershell.exe'), ('TargetFilename', 'contains', '\\__PSScriptPolicyTest_')]),
    # The forensics client's own script staging (92217). The run itself stays
    # logged as a process start.
    ('FileCreate', [('Image', 'is', 'C:\\Program Files\\SocBlitz Agent\\socblitz-forensics.exe'), ('TargetFilename', 'begin with', 'C:\\Windows\\SystemTemp\\tmp'), ('TargetFilename', 'end with', '.ps1')]),
    # SCA policy checks: agent -> powershell -> secedit, with their temp file
    ('FileCreate', [('Image', 'is', SYSWOW + 'SecEdit.exe'), ('TargetFilename', 'is', 'C:\\Windows\\Temp\\secpol.cfg')]),

    ('RegistryEvent', [('Image', 'is', SYS32 + 'DFSRs.exe'), ('TargetObject', 'begin with', 'HKLM\\System\\CurrentControlSet\\Services\\DFSR\\Parameters\\')]),

    # DLLs that WMI, BITS and scheduler hosts load all day. Stock image-load rules
    # key on other DLLs or on other hosts, so these stay detectable elsewhere.
    ('ImageLoad', [('Image', 'begin with', SYS32 + 'wbem\\Wm'), ('ImageLoaded', 'is', SYS32 + 'wbem\\wmiutils.dll')]),
    ('ImageLoad', [('Image', 'begin with', SYS32 + 'wbem\\Wm'), ('ImageLoaded', 'is', SYS32 + 'amsi.dll')]),
    ('ImageLoad', [('Image', 'begin with', SYS32 + 'wbem\\Wm'), ('ImageLoaded', 'is', SYS32 + 'BitsProxy.dll')]),
    ('ImageLoad', [('Image', 'begin with', SYS32 + 'wbem\\Wm'), ('ImageLoaded', 'begin with', DEFENDER)]),
    ('ImageLoad', [('Image', 'is', SYS32 + 'svchost.exe'), ('ImageLoaded', 'is', SYS32 + 'amsi.dll')]),
    ('ImageLoad', [('Image', 'is', SYS32 + 'svchost.exe'), ('ImageLoaded', 'is', SYS32 + 'BitsProxy.dll')]),
    ('ImageLoad', [('Image', 'is', SYS32 + 'svchost.exe'), ('ImageLoaded', 'is', SYS32 + 'urlmon.dll')]),
    ('ImageLoad', [('Image', 'is', SYS32 + 'svchost.exe'), ('ImageLoaded', 'begin with', DEFENDER)]),
    ('ImageLoad', [('Image', 'begin with', 'C:\\Program Files\\Common Files\\Acronis\\Agent\\bin\\'), ('ImageLoaded', 'is', SYS32 + 'wbem\\wmiutils.dll')]),

    ('ImageLoad', [('Image', 'begin with', SPLASHTOP), ('ImageLoaded', 'end with', '\\dbghelp.dll')]),

    # The agent inspects processes for inventory. Access to lsass by anything else is logged.
    ('ProcessAccess', [('SourceImage', 'is', AGENT), ('GrantedAccess', 'is', '0x1410')]),
    ('ProcessAccess', [('SourceImage', 'is', AGENT), ('GrantedAccess', 'is', '0x1fffff'), ('TargetImage', 'excludes', 'lsass.exe')]),
]


def loose_process_exclude(el):
    """A bare file name with no path: renaming malware to it would hide the process."""
    return el.tag in ('Image', 'ParentImage') and '\\' not in (el.text or '')


def add_tuning(ef):
    exclude = {}
    for group in ef:
        for ev in group:
            if ev.get('onmatch') == 'exclude':
                exclude.setdefault(ev.tag, ev)
    for event, conditions in TUNING:
        rule = ET.SubElement(exclude[event], 'Rule', {'groupRelation': 'and'})
        for field, condition, value in conditions:
            ET.SubElement(rule, field, {'condition': condition}).text = value


def main(src, out, tag):
    root = ET.parse(src).getroot()
    root.find('HashAlgorithms').text = 'md5,sha256,IMPHASH'
    ef = root.find('EventFiltering')

    dropped = kept = 0
    for group in list(ef):
        for ev in list(group):
            if ev.tag == 'ProcessCreate' and ev.get('onmatch') == 'include':
                dropped += len(ev)
                group.remove(ev)
            elif ev.tag == 'ProcessCreate':
                kept += len(ev)
            elif ev.tag == 'DnsQuery':
                group.remove(ev)
        if len(group) == 0:
            ef.remove(group)
    if dropped < MIN_INCLUDES or not kept:
        sys.exit(f'unexpected upstream shape: {dropped} ProcessCreate includes, {kept} excludes')

    loose = 0
    for group in ef:
        for ev in group:
            if ev.tag == 'ProcessCreate':
                for el in list(ev):
                    if loose_process_exclude(el):
                        print('  dropped loose exclude:', el.tag, el.get('condition'), el.text)
                        ev.remove(el)
                        loose += 1
    add_tuning(ef)

    group = ET.SubElement(ef, 'RuleGroup', {'name': '', 'groupRelation': 'or'})
    ET.SubElement(group, 'DnsQuery', {'onmatch': 'include'})

    ET.indent(root, '  ')
    body = ET.tostring(root, encoding='unicode')
    notice = (
        f'<!-- SocBlitz Agent Sysmon profile, generated by agent/lib/sysmon_config.py.\n'
        f'     Derived from sysmon-modular {tag} (github.com/olafhartong/sysmon-modular),\n'
        f'     Copyright (c) Olaf Hartong, MIT licence. Changes: all process starts\n'
        f'     logged, DNS queries off, hashes md5/sha256/imphash, tuned exclusions. -->\n'
    )
    data = (notice + body + '\n').replace('\n', '\r\n')
    data.encode('ascii')   # the MSI custom action writes these as ANSI text
    with open(out, 'w', encoding='ascii', newline='') as f:
        f.write(data)
    print(f'{out}: {len(data)} bytes, dropped {dropped} ProcessCreate includes and {loose} loose excludes, '
          f'kept {kept - loose} excludes, added {len(TUNING)} tuned rules')


if __name__ == '__main__':
    main(*sys.argv[1:4])
