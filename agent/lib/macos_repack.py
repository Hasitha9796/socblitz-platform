#!/usr/bin/env python3
"""
Rebrand a macOS component .pkg (a xar archive) and add the SocBlitz Forensics
client to it, without touching the installed file tree.

A flat .pkg holds four members: Bom, Payload, Scripts and PackageInfo. The
Bom is the inventory macOS Installer trusts when laying the Payload down, so
adding files to the Payload means regenerating the Bom - and mkbom does not
exist off macOS. This script therefore leaves Payload and Bom byte-identical
and delivers the forensics client through the Scripts archive instead: the
postinstall already runs as root with the script directory alongside it, so
it can place the binary and register the launchd service itself. The agent
half of the package is then bit-for-bit what Wazuh shipped.

Apple's signature cannot survive any edit. The output is unsigned and must be
signed on a Mac with SocBlitz's own Developer ID Installer certificate:

    productsign --sign "Developer ID Installer: <SocBlitz> (TEAMID)" \\
        socblitz-agent-...-unsigned.pkg socblitz-agent-....pkg
    xcrun notarytool submit socblitz-agent-....pkg --keychain-profile <profile> --wait
    xcrun stapler staple socblitz-agent-....pkg
"""
import gzip
import hashlib
import io
import os
import re
import struct
import subprocess
import sys
import tempfile
import time

XAR_MAGIC = 0x78617221
HEADER_SIZE = 28


def read_pkg(path):
    blob = open(path, 'rb').read()
    magic, hsize, ver, toc_c, toc_u, alg = struct.unpack('>IHHQQI', blob[:28])
    if magic != XAR_MAGIC:
        raise ValueError('not a xar archive')
    import zlib
    toc = zlib.decompress(blob[hsize:hsize + toc_c]).decode()
    heap = hsize + toc_c
    members = {}
    for blk in re.finditer(r'<file id="\d+">.*?</file>', toc, re.S):
        b = blk.group(0)
        name = re.search(r'<name>([^<]+)</name>', b).group(1)
        off = int(re.search(r'<offset>(\d+)</offset>', b).group(1))
        ln = int(re.search(r'<length>(\d+)</length>', b).group(1))
        enc = re.search(r'<encoding style="([^"]+)"', b)
        members[name] = {
            'raw': blob[heap + off: heap + off + ln],
            'encoding': enc.group(1) if enc else 'application/octet-stream',
            'size': int(re.search(r'<size>(\d+)</size>', b).group(1)),
        }
    return members


def _decompress(data):
    """Members are stored zlib-deflated, gzip-wrapped or raw, and the TOC's
    encoding attribute does not reliably say which (PackageInfo is labelled
    x-gzip but is bare deflate). Sniff, and remember how to put it back."""
    import zlib
    if data[:2] == b'\x1f\x8b':
        return gzip.decompress(data), 'gzip'
    try:
        return zlib.decompress(data), 'zlib'
    except zlib.error:
        return data, 'raw'


def _compress(data, kind):
    import zlib
    if kind == 'gzip':
        return gzip.compress(data, 9)
    if kind == 'zlib':
        return zlib.compress(data, 9)
    return data


def write_pkg(path, members, order):
    """Write an unsigned xar with the given members (name -> raw stored bytes)."""
    import zlib
    entries, heap = [], bytearray()
    heap += b'\0' * 20                       # slot for the TOC checksum
    for i, name in enumerate(order, start=1):
        m = members[name]
        raw = m['raw']
        offset = len(heap)
        heap += raw
        digest = hashlib.sha1(raw).hexdigest()
        entries.append(f"""  <file id="{i}">
   <data>
    <length>{len(raw)}</length>
    <encoding style="{m['encoding']}"/>
    <offset>{offset}</offset>
    <size>{m['size']}</size>
    <extracted-checksum style="sha1">{m['extracted_sha1']}</extracted-checksum>
    <archived-checksum style="sha1">{digest}</archived-checksum>
   </data>
   <ctime>{m['time']}</ctime>
   <mtime>{m['time']}</mtime>
   <atime>{m['time']}</atime>
   <group>wheel</group>
   <gid>0</gid>
   <user>root</user>
   <uid>0</uid>
   <mode>0644</mode>
   <type>file</type>
   <name>{name}</name>
  </file>""")
    toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar>\n <toc>\n'
           f'  <creation-time>{time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())}</creation-time>\n'
           '  <checksum style="sha1">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n'
           + '\n'.join(entries) + '\n </toc>\n</xar>\n').encode()
    toc_c = zlib.compress(toc, 9)
    heap[0:20] = hashlib.sha1(toc_c).digest()
    out = struct.pack('>IHHQQI', XAR_MAGIC, HEADER_SIZE, 1, len(toc_c), len(toc), 1)
    open(path, 'wb').write(out + toc_c + bytes(heap))


def repack(src, dst, identifier, forensics_bin, forensics_conf, service_script,
           hook_text):
    members = read_pkg(src)
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())

    # --- PackageInfo: rebrand the receipt identifier -------------------------
    pi_raw, pi_kind = _decompress(members['PackageInfo']['raw'])
    pi = pi_raw.decode()
    pi = re.sub(r'identifier="[^"]+"', f'identifier="{identifier}"', pi, count=1)
    pi_new = pi.encode()

    # --- Scripts: carry the forensics client and install it in postinstall ---
    sc_raw, sc_kind = _decompress(members['Scripts']['raw'])
    with tempfile.TemporaryDirectory() as td:
        sd = os.path.join(td, 's')
        os.makedirs(sd)
        subprocess.run(['cpio', '-idmu', '--quiet'], cwd=sd, input=sc_raw, check=True)
        for src_file, name, mode in (
                (forensics_bin, 'socblitz-forensics', 0o755),
                (forensics_conf, 'forensics.config.yaml', 0o600),
                (service_script, 'socblitz-forensics-postinstall.sh', 0o755)):
            with open(os.path.join(sd, name), 'wb') as f:
                f.write(open(src_file, 'rb').read())
            os.chmod(os.path.join(sd, name), mode)
        post = os.path.join(sd, 'postinstall')
        with open(post, 'a') as f:
            f.write(hook_text)
        os.chmod(post, 0o755)
        names = subprocess.run(['find', '.', '-depth'], cwd=sd,
                               capture_output=True, text=True, check=True).stdout
        # odc (070707) is what Apple's own packages use here.
        sc_new = subprocess.run(['cpio', '-o', '-H', 'odc', '--quiet'], cwd=sd,
                                input=names.encode(), capture_output=True,
                                check=True).stdout

    out = {}
    for name, data, kind in (('PackageInfo', pi_new, pi_kind),
                             ('Scripts', sc_new, sc_kind)):
        stored = _compress(data, kind)
        # extracted-checksum is over the member as extracted,
        # archived-checksum over the bytes stored in the heap.
        out[name] = {'raw': stored,
                     'encoding': members[name]['encoding'],
                     'size': len(stored),
                     'extracted_sha1': hashlib.sha1(data).hexdigest(),
                     'time': now}
    for name in ('Bom', 'Payload'):            # untouched, so the Bom stays true
        m = members[name]
        out[name] = {'raw': m['raw'], 'encoding': m['encoding'], 'size': m['size'],
                     'extracted_sha1': hashlib.sha1(m['raw']).hexdigest(),
                     'time': now}
    write_pkg(dst, out, ['Bom', 'Payload', 'Scripts', 'PackageInfo'])


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('src'); ap.add_argument('dst')
    ap.add_argument('--identifier', required=True)
    ap.add_argument('--forensics-bin', required=True)
    ap.add_argument('--forensics-conf', required=True)
    ap.add_argument('--service-script', required=True)
    ap.add_argument('--hook-file', required=True)
    a = ap.parse_args()
    repack(a.src, a.dst, a.identifier, a.forensics_bin, a.forensics_conf,
           a.service_script, open(a.hook_file).read())
