#!/usr/bin/env python3
"""
Minimal xar (eXtensible ARchive) reader/writer for macOS flat packages.

Apple's `pkgutil --expand` / `pkgutil --flatten` and the `xar` tool are not
available on Linux, and the Wazuh macOS agent is a signed flat package that
7-Zip mis-extracts. This module implements exactly the subset a *flat
component package* uses: a single level of regular files (PackageInfo, Bom,
Payload, Scripts), gzip or stored encoding, sha1 checksums, no signature.

    xar.py extract <pkg> <dir>
    xar.py create  <dir> <pkg>        # every regular file in <dir>, top level only

The output is unsigned: `productsign` on a Mac adds the Developer ID
signature before distribution (see agent/README.md).
"""
import hashlib
import os
import struct
import sys
import time
import zlib
import xml.etree.ElementTree as ET

HEADER = struct.Struct('>4sHHQQI')   # magic, header size, version, toc zlen, toc len, cksum alg
MAGIC = b'xar!'
CKSUM_SHA1 = 1


def _read_toc(fh):
    magic, hsize, version, toc_zlen, toc_len, cksum = HEADER.unpack(fh.read(HEADER.size))
    if magic != MAGIC:
        raise SystemExit(f'not a xar archive (magic {magic!r})')
    if cksum not in (CKSUM_SHA1, 0):
        raise SystemExit(f'unsupported toc checksum algorithm {cksum}')
    fh.seek(hsize)
    toc = zlib.decompress(fh.read(toc_zlen))
    if len(toc) != toc_len:
        raise SystemExit('toc length mismatch')
    return hsize + toc_zlen, ET.fromstring(toc)


def extract(pkg, out):
    os.makedirs(out, exist_ok=True)
    with open(pkg, 'rb') as fh:
        heap, root = _read_toc(fh)
        for f in root.iter('file'):
            if f.findtext('type') != 'file':
                continue
            name = f.findtext('name')
            data = f.find('data')
            # <length> is the archived (on-heap) byte count, <size> the extracted one.
            off = int(data.findtext('offset'))
            length = int(data.findtext('length'))
            enc = data.find('encoding').get('style')
            fh.seek(heap + off)
            blob = fh.read(length)
            if enc == 'application/x-gzip':
                blob = zlib.decompress(blob)
            elif enc != 'application/octet-stream':
                raise SystemExit(f'unsupported encoding {enc} for {name}')
            want = data.findtext('extracted-checksum')
            if want and hashlib.sha1(blob).hexdigest() != want:
                raise SystemExit(f'checksum mismatch extracting {name}')
            with open(os.path.join(out, name), 'wb') as o:
                o.write(blob)
            mode = f.findtext('mode')
            if mode:
                os.chmod(os.path.join(out, name), int(mode, 8))


def _file_entry(fid, name, raw, encoded, offset, gz):
    sha_raw = hashlib.sha1(raw).hexdigest()
    sha_enc = hashlib.sha1(encoded).hexdigest()
    style = 'application/x-gzip' if gz else 'application/octet-stream'
    now = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    return (
        f'  <file id="{fid}">\n'
        f'   <data>\n'
        f'    <length>{len(encoded)}</length>\n'
        f'    <offset>{offset}</offset>\n'
        f'    <size>{len(raw)}</size>\n'
        f'    <encoding style="{style}"/>\n'
        f'    <extracted-checksum style="sha1">{sha_raw}</extracted-checksum>\n'
        f'    <archived-checksum style="sha1">{sha_enc}</archived-checksum>\n'
        f'   </data>\n'
        f'   <ctime>{now}</ctime>\n   <mtime>{now}</mtime>\n   <atime>{now}</atime>\n'
        f'   <group>wheel</group>\n   <gid>0</gid>\n   <user>root</user>\n   <uid>0</uid>\n'
        f'   <mode>0644</mode>\n'
        f'   <type>file</type>\n'
        f'   <name>{name}</name>\n'
        f'  </file>\n'
    )


def create(src_dir, pkg):
    # Order matters only cosmetically; keep Apple's usual layout.
    names = sorted(n for n in os.listdir(src_dir) if os.path.isfile(os.path.join(src_dir, n)))
    entries, heap = [], bytearray()
    heap += b'\0' * 20                       # slot for the toc checksum (offset 0, size 20)
    fid = 1
    for name in names:
        raw = open(os.path.join(src_dir, name), 'rb').read()
        # Payload/Scripts are already gzip'd cpio; gzip only the small text members.
        gz = name in ('PackageInfo', 'Distribution', 'Bom') or name.endswith('.plist')
        encoded = zlib.compress(raw, 9) if gz else raw
        entries.append(_file_entry(fid, name, raw, encoded, len(heap), gz))
        heap += encoded
        fid += 1
    toc = (
        '<?xml version="1.0" encoding="UTF-8"?>\n<xar>\n <toc>\n'
        f'  <creation-time>{time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())}</creation-time>\n'
        '  <checksum style="sha1">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n'
        + ''.join(entries) + ' </toc>\n</xar>\n'
    ).encode()
    toc_z = zlib.compress(toc, 9)
    heap[0:20] = hashlib.sha1(toc_z).digest()
    with open(pkg, 'wb') as o:
        o.write(HEADER.pack(MAGIC, HEADER.size, 1, len(toc_z), len(toc), CKSUM_SHA1))
        o.write(toc_z)
        o.write(heap)


def verify(pkg):
    """Re-read every member and check its checksums; exit non-zero on failure."""
    with open(pkg, 'rb') as fh:
        heap, root = _read_toc(fh)
        fh.seek(0)
        hdr = fh.read(HEADER.size)
        _, hsize, _, toc_zlen, _, _ = HEADER.unpack(hdr)
        fh.seek(hsize)
        toc_z = fh.read(toc_zlen)
        ck = root.find('toc/checksum')
        fh.seek(heap + int(ck.findtext('offset')))
        if fh.read(int(ck.findtext('size'))) != hashlib.sha1(toc_z).digest():
            raise SystemExit('toc checksum mismatch')
        n = 0
        for f in root.iter('file'):
            data = f.find('data')
            fh.seek(heap + int(data.findtext('offset')))
            blob = fh.read(int(data.findtext('length')))
            if hashlib.sha1(blob).hexdigest() != data.findtext('archived-checksum'):
                raise SystemExit(f'archived checksum mismatch: {f.findtext("name")}')
            if data.find('encoding').get('style') == 'application/x-gzip':
                blob = zlib.decompress(blob)
            if hashlib.sha1(blob).hexdigest() != data.findtext('extracted-checksum') \
                    or len(blob) != int(data.findtext('size')):
                raise SystemExit(f'extracted checksum/size mismatch: {f.findtext("name")}')
            n += 1
        print(f'{pkg}: ok ({n} members)')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == 'extract':
        extract(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 4 and sys.argv[1] == 'create':
        create(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == 'verify':
        verify(sys.argv[2])
    else:
        raise SystemExit(__doc__)
