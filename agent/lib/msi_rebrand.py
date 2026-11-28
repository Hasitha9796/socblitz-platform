#!/usr/bin/env python3
"""
Turns the official wazuh-agent MSI into the SocBlitz Agent MSI, on Linux, with
msitools (msiinfo/msibuild). Nothing inside the CAB - the agent binaries and
their install layout - is touched; only database tables and summary info.

    msi_rebrand.py <src.msi> <out.msi> --work <dir> --art <dir>
                   [--exe64 <forensics amd64 exe>] [--exe32 <forensics 386 exe>]

Branding comes from the SOCBLITZ_* / WAZUH_* environment (socblitz-agent.env).

What changes
  Property        ProductName, Manufacturer, ARP* links, a new ProductCode
                  (derived deterministically from the upstream one) so the
                  SocBlitz build is a different product; the UpgradeCode is kept
                  so it *upgrades* a stock Wazuh agent in place instead of
                  installing beside it.
  Feature / ServiceInstall / Directory / Dialog / Control / WixInternetShortcut
                  every visible "Wazuh" string. The service *name* (WazuhSvc)
                  stays: the agent binary controls the service by that name.
  Icon / Binary   ARP icon, WixUI banner and side panel from branding/assets.
  RegLocator / AppSearch
                  the install dir is remembered under
                  HKLM\\SOFTWARE\\<Manufacturer>\\<ProductName>; a second lookup
                  of the stock Wazuh key keeps a custom install dir across the
                  first Wazuh -> SocBlitz upgrade.
  Binary / CustomAction / InstallExecuteSequence   (only with --exe64/--exe32)
                  the forensics client is stored as a Binary stream and run as
                  a deferred, non-impersonated custom action after
                  StartServices ("service install") and before StopServices on
                  full uninstall ("service remove"). `service install` copies
                  the binary to the install_path embedded in its config and
                  registers the SocBlitzForensics Windows service.
  Property / Binary / CustomAction / InstallExecuteSequence   (only with --sysmon-ca)
                  a JScript action (lib/sysmon_ca.py) installs Sysmon before
                  StartServices, so the agent's first start already finds the
                  channel, and removes it before StopServices on full uninstall.
                  SOCBLITZ_SYSMON=0 opts out; SOCBLITZ_SYSMON_SOURCE overrides the
                  download location. The action can't fail the install.
"""
import argparse
import os
import shutil
import subprocess
import sys
import uuid

E = os.environ
NAME = E['SOCBLITZ_NAME']
VENDOR = E['SOCBLITZ_VENDOR']
URL = E['SOCBLITZ_URL']
CONTACT = E['SOCBLITZ_CONTACT']
SUMMARY = E['SOCBLITZ_SUMMARY']
DESCRIPTION = E['SOCBLITZ_DESCRIPTION']
RELEASE = f"{E['WAZUH_VERSION']}-{E['WAZUH_REVISION']}socblitz{E['SOCBLITZ_PKG_REVISION']}"


def sh(*cmd, cwd=None):
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL)


def guid(*parts):
    return '{' + str(uuid.uuid5(uuid.NAMESPACE_OID, 'socblitz/socblitz-agent/' + '/'.join(parts))).upper() + '}'


class Idt:
    """One exported table: 3 header lines kept verbatim, rows as byte lists."""

    def __init__(self, tables, name):
        self.path = os.path.join(tables, name + '.idt')
        data = open(self.path, 'rb').read()
        self.eol = b'\r\n' if b'\r\n' in data[:200] else b'\n'
        raw = data.split(self.eol)
        self.header, body = raw[:3], raw[3:]
        if body and body[-1] == b'':
            body.pop()
        self.rows = [r.split(b'\t') for r in body]
        self.cols = self.header[0].split(b'\t')
        self.name = name

    def col(self, c):
        return self.cols.index(c.encode())

    def set(self, key, col, value, key_col=0):
        for r in self.rows:
            if r[key_col] == key.encode():
                r[self.col(col)] = value.encode()
                return True
        return False

    def add(self, **vals):
        row = [b''] * len(self.cols)
        for c, v in vals.items():
            row[self.col(c)] = v.encode()
        self.rows.append(row)

    def save(self):
        with open(self.path, 'wb') as f:
            f.write(self.eol.join(self.header + [b'\t'.join(r) for r in self.rows]) + self.eol)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src'); ap.add_argument('out')
    ap.add_argument('--work', required=True); ap.add_argument('--art', required=True)
    ap.add_argument('--exe64'); ap.add_argument('--exe32')
    ap.add_argument('--sysmon-ca')
    a = ap.parse_args()

    tables = os.path.join(a.work, 'tables')
    os.makedirs(tables, exist_ok=True)
    names = ['Property', 'Feature', 'ServiceInstall', 'Directory', 'Dialog',
             'WixInternetShortcut', 'Icon', 'Binary', 'CustomAction',
             'InstallExecuteSequence', 'RegLocator', 'AppSearch']
    for n in names:   # the IDT goes to stdout; stream columns land in tables/<Table>/
        with open(os.path.join(tables, n + '.idt'), 'wb') as f:
            subprocess.run(['msiinfo', 'export', os.path.abspath(a.src), n], cwd=tables, check=True, stdout=f)
    t = {n: Idt(tables, n) for n in names}

    # ---- identity ---------------------------------------------------------
    p = t['Property']
    upstream_code = next(r[1] for r in p.rows if r[0] == b'ProductCode').decode()
    p.set('ProductName', 'Value', NAME)
    p.set('Manufacturer', 'Value', VENDOR)
    p.set('ProductCode', 'Value', guid('product', upstream_code, RELEASE))
    for k, v in (('ARPURLINFOABOUT', URL), ('ARPHELPLINK', URL),
                 ('ARPCONTACT', CONTACT), ('ARPCOMMENTS', SUMMARY)):
        if not p.set(k, 'Value', v):
            p.add(Property=k, Value=v)

    # ---- visible strings -------------------------------------------------
    t['Feature'].set('MainFeature', 'Title', NAME)
    t['Feature'].set('MainFeature', 'Description', f'Install the {NAME} program files')
    for r in t['ServiceInstall'].rows:              # keep Name (WazuhSvc); rename what users see
        r[t['ServiceInstall'].col('DisplayName')] = NAME.encode()
        r[t['ServiceInstall'].col('Description')] = f'{NAME} ({VENDOR}) endpoint security service'.encode()
    t['Directory'].set('ProgramMenuDir', 'DefaultDir', 'SOCBLITZ|' + NAME)
    for r in t['WixInternetShortcut'].rows:
        r[t['WixInternetShortcut'].col('Target')] = URL.encode()
    for r in t['Dialog'].rows:
        if r[t['Dialog'].col('Title')] == b'Wazuh Agent Setup':
            r[t['Dialog'].col('Title')] = b'[ProductName] Setup'
    # Control holds the multi-line licence RTF, which msitools cannot re-import
    # (its own export is not round-trip safe), so its one branded row is
    # rewritten with SQL below instead of through an IDT.
    control_sql = ("UPDATE `Control` SET `Text` = 'Enabling this option allows [ProductName] "
                   "to generate debug information in the event of an agent failure.' "
                   "WHERE `Dialog_` = 'CustomCheckDialog' AND `Control` = 'Description'")

    # ---- artwork ---------------------------------------------------------
    shutil.copy(os.path.join(a.art, 'icon.ico'), os.path.join(tables, 'Icon', 'Icon.icon.ico'))
    for stream in ('WixUI_Bmp_Banner', 'CustomImage'):
        shutil.copy(os.path.join(a.art, 'banner.png'), os.path.join(tables, 'Binary', 'Binary.' + stream))
    shutil.copy(os.path.join(a.art, 'dialog.png'), os.path.join(tables, 'Binary', 'Binary.WixUI_Bmp_Dialog'))

    # ---- remember a stock Wazuh install dir on first upgrade -------------
    t['RegLocator'].add(Signature_='WazuhLegacyInstallDir', Root='2',
                        Key=r'Software\Wazuh, Inc.\Wazuh Agent', Name='WazuhInstallDir', Type='2')
    t['AppSearch'].add(Property='APPLICATIONFOLDER', Signature_='WazuhLegacyInstallDir')

    # ---- forensics client -----------------------------------------------
    # 3074 = EXE stored in Binary table (2) + deferred (1024) + no impersonation (2048)
    forensics = False
    for exe, tag, cond in ((a.exe64, '64', 'VersionNT64'), (a.exe32, '32', 'NOT VersionNT64')):
        if not exe:
            continue
        forensics = True
        stream = 'SocBlitzForensics' + tag
        shutil.copy(exe, os.path.join(tables, 'Binary', 'Binary.' + stream))
        t['Binary'].add(Name=stream, Data='Binary.' + stream)
        t['CustomAction'].add(Action=f'SocBlitzForensicsInstall{tag}', Type='3074', Source=stream, Target='service install')
        t['CustomAction'].add(Action=f'SocBlitzForensicsRemove{tag}', Type='3074', Source=stream, Target='service remove')
        t['InstallExecuteSequence'].add(Action=f'SocBlitzForensicsInstall{tag}',
                                        Condition=f'NOT REMOVE~="ALL" AND {cond}',
                                        Sequence=str(5901 if tag == '64' else 5902))
        t['InstallExecuteSequence'].add(Action=f'SocBlitzForensicsRemove{tag}',
                                        Condition=f'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE AND {cond}',
                                        Sequence=str(1898 if tag == '64' else 1899))

    # ---- Sysmon ------------------------------------------------------------
    # 3141 = JScript in Binary (5) + ignore return code (64) + deferred (1024) +
    # no impersonation (2048). A deferred action only sees its CustomActionData,
    # set by the type 51 action of the same name just before it.
    if a.sysmon_ca:
        shutil.copy(a.sysmon_ca, os.path.join(tables, 'Binary', 'Binary.SocBlitzSysmonCA'))
        t['Binary'].add(Name='SocBlitzSysmonCA', Data='Binary.SocBlitzSysmonCA')
        p.add(Property='SOCBLITZ_SYSMON', Value='1')
        secure = next(r[1] for r in p.rows if r[0] == b'SecureCustomProperties').decode()
        p.set('SecureCustomProperties', 'Value', secure + ';SOCBLITZ_SYSMON;SOCBLITZ_SYSMON_SOURCE')
        seq = t['InstallExecuteSequence']
        for action, target, sequence, cond in (
            ('SocBlitzSysmonInstall', 'install', 5896, 'NOT REMOVE~="ALL" AND SOCBLITZ_SYSMON<>"0"'),
            ('SocBlitzSysmonRemove', 'remove', 1896, 'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE'),
        ):
            data = action + 'Data'
            t['CustomAction'].add(Action=data, Type='51', Source=action, Target='[APPLICATIONFOLDER]|[SOCBLITZ_SYSMON_SOURCE]')
            t['CustomAction'].add(Action=action, Type='3141', Source='SocBlitzSysmonCA', Target=target)
            seq.add(Action=data, Condition=cond, Sequence=str(sequence))
            seq.add(Action=action, Condition=cond, Sequence=str(sequence + 1))

    for x in t.values():
        x.save()

    # ---- write the package ----------------------------------------------
    shutil.copy(a.src, a.out)
    cmd = ['msibuild', os.path.abspath(a.out)]
    for n in names:
        cmd += ['-i', n + '.idt']
    sh(*cmd, cwd=tables)
    sh('msibuild', a.out, '-q', control_sql)
    subject = DESCRIPTION if len(DESCRIPTION) < 500 else SUMMARY
    sh('msibuild', a.out, '-s', subject, VENDOR, 'Intel;1033', guid('package', upstream_code, RELEASE))
    print('forensics=' + ('yes' if forensics else 'no'))


if __name__ == '__main__':
    main()
