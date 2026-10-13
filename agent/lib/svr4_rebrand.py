#!/usr/bin/env python3
"""
Rebrands a Solaris 10 SVR4 package datastream (the .pkg produced by
`pkgtrans -s`) without Solaris tooling.

    svr4_rebrand.py <in.pkg> <out.pkg> --name N --vendor V --email E --desc D

Layout of a datastream, which this preserves exactly apart from the two
rewritten members:

    block 0        "# PaCkAgE DaTaStReAm" header (pkg name, parts, max part size)
    cpio #1        <pkg>/pkginfo + <pkg>/pkgmap        (SVR4 "newc", 512-padded)
    cpio #2..n     the part(s): pkginfo, pkgmap, install/*, root/*  (same format)

pkginfo is rewritten in both archives (NAME, VENDOR, EMAIL, DESC, HOTLINE);
the PKG abbreviation is deliberately left alone because SVR4 has no
"replaces" mechanism - a renamed package would install *beside* an existing
wazuh-agent instead of upgrading it. pkgmap's `i pkginfo` line gets the new
size and System V checksum so pkgadd/pkgchk stay happy. Every other cpio
entry is copied byte for byte.
"""
import argparse
import re
import struct

BLOCK = 512
NEWC = b'070701'


def sysv_sum(data):
    """`sum -s` (System V): what pkgmap stores for its checksum column."""
    s = sum(data)
    r = (s & 0xffff) + ((s & 0xffffffff) >> 16)
    return (r & 0xffff) + (r >> 16)


def pad4(n):
    return (n + 3) & ~3


def read_cpio(buf, pos):
    """Yields (header_bytes, name, data, entry_start, entry_end) for each
    newc entry from pos up to and including the trailer."""
    while True:
        start = pos
        hdr = buf[pos:pos + 110]
        if hdr[:6] != NEWC:
            raise SystemExit(f'not a newc cpio header at offset {pos}')
        fields = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        filesize, namesize = fields[6], fields[11]
        name = buf[pos + 110:pos + 110 + namesize - 1]
        data_start = start + pad4(110 + namesize)
        data = buf[data_start:data_start + filesize]
        end = data_start + pad4(filesize)
        yield hdr, name, data, start, end
        pos = end
        if name == b'TRAILER!!!':
            return


def newc_entry(hdr, name, data):
    """Re-emit an entry with a possibly different data length, keeping every
    other header field (inode, mode, owner, mtime...) as it was."""
    fields = [int(hdr[6 + i * 8:14 + i * 8], 16) for i in range(13)]
    fields[6] = len(data)
    out = NEWC + b''.join(b'%08x' % f for f in fields)
    out += name + b'\0'
    out += b'\0' * (pad4(len(out)) - len(out))
    out += data
    out += b'\0' * (pad4(len(data)) - len(data))
    return out


def rewrite_pkginfo(text, a):
    """NAME/VENDOR/EMAIL replaced, DESC/HOTLINE set; everything else kept."""
    lines = text.decode('utf-8', 'surrogateescape').splitlines()
    out, seen = [], set()
    repl = {'NAME': a.name, 'VENDOR': a.vendor, 'EMAIL': a.email,
            'DESC': a.desc, 'HOTLINE': a.email}
    for l in lines:
        k = l.split('=', 1)[0]
        if k in repl:
            out.append(f'{k}={repl[k]}')
            seen.add(k)
        else:
            out.append(l)
    for k in ('DESC', 'HOTLINE'):
        if k not in seen:
            out.append(f'{k}={repl[k]}')
    return ('\n'.join(out) + '\n').encode('utf-8', 'surrogateescape')


def rewrite_pkgmap(text, pkginfo):
    def fix(m):
        return f'{m.group(1)} i pkginfo {len(pkginfo)} {sysv_sum(pkginfo)} {m.group(2)}'
    new, n = re.subn(r'^(\d+) i pkginfo \d+ \d+ (\d+)$', fix, text.decode(), flags=re.M)
    if n != 1:
        raise SystemExit('pkgmap has no "i pkginfo" line')
    return new.encode()


def rebuild_archive(buf, pos, pkginfo, pkgmap):
    """Copies one cpio archive, swapping the pkginfo/pkgmap members.
    Returns (bytes, end_offset_in_input)."""
    out = bytearray()
    end = pos
    for hdr, name, data, start, entry_end in read_cpio(buf, pos):
        base = name.rsplit(b'/', 1)[-1]
        if base == b'pkginfo':
            out += newc_entry(hdr, name, pkginfo)
        elif base == b'pkgmap':
            out += newc_entry(hdr, name, pkgmap)
        else:
            out += buf[start:entry_end]
        end = entry_end
    out += b'\0' * (-len(out) % BLOCK)
    end += -end % BLOCK
    return bytes(out), end


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src'); ap.add_argument('out')
    for k in ('name', 'vendor', 'email', 'desc'):
        ap.add_argument('--' + k, required=True)
    a = ap.parse_args()

    buf = open(a.src, 'rb').read()
    if not buf.startswith(b'# PaCkAgE DaTaStReAm\n'):
        raise SystemExit('not a package datastream')
    hdr_end = buf.index(b'# end of header\n') + len(b'# end of header\n')
    header = buf[:hdr_end + (-hdr_end % BLOCK)]
    pkg, nparts, maxpart = buf[len(b'# PaCkAgE DaTaStReAm\n'):hdr_end].split(b'\n')[0].split()
    if int(nparts) != 1:
        raise SystemExit(f'{nparts} parts: only single-part streams are handled')

    # Take the originals from the first archive, derive the replacements once.
    pkginfo = pkgmap = None
    for _, name, data, _, _ in read_cpio(buf, len(header)):
        if name.endswith(b'/pkginfo'): pkginfo = data
        if name.endswith(b'/pkgmap'):  pkgmap = data
    if pkginfo is None or pkgmap is None:
        raise SystemExit('pkginfo/pkgmap missing from the datastream index')
    new_info = rewrite_pkginfo(pkginfo, a)
    new_map = rewrite_pkgmap(pkgmap, new_info)

    index, pos = rebuild_archive(buf, len(header), new_info, new_map)
    part, pos = rebuild_archive(buf, pos, new_info, new_map)
    if pos != len(buf):
        raise SystemExit(f'{len(buf) - pos} trailing bytes after the last part; refusing to guess')

    # The header's max-part-size only ever needs to grow.
    part_blocks = len(part) // BLOCK
    maxpart = max(int(maxpart), part_blocks)
    line = b'%s 1 %d\n' % (pkg, maxpart)
    header = b'# PaCkAgE DaTaStReAm\n' + line + b'# end of header\n'
    header += b'\0' * (-len(header) % BLOCK)
    # pkgmap's first line carries the same number
    new_map2 = re.sub(rb'^: 1 \d+$', b': 1 %d' % maxpart, new_map, count=1, flags=re.M)
    if new_map2 != new_map:
        index, pos = rebuild_archive(buf, len(header), new_info, new_map2)
        part, pos = rebuild_archive(buf, pos, new_info, new_map2)

    with open(a.out, 'wb') as f:
        f.write(header + index + part)


if __name__ == '__main__':
    main()
