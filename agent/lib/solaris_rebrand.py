#!/usr/bin/env python3
"""
Rebrand the Solaris agent packages in place, without changing any length.

Neither Solaris packaging format can be safely rebuilt off Solaris:

  * an SVR4 datastream (.pkg) embeds its content in 512-byte-aligned cpio
    archives, and pkgmap records the size and checksum of every info file,
    including pkginfo itself;
  * an IPS archive (.p5p) is a tar whose pkg5.index records a byte offset and
    length for each member.

Both stay perfectly valid if the edits keep every member exactly as long as
it was - so this script rewrites the visible branding strings and pads the
free-text field back out to the original length, then repairs the one thing
that legitimately changes: pkgmap's checksum for pkginfo (a plain sum of the
file's bytes, verified against the stock package).

Not renamed: the SVR4 PKG abbreviation and the IPS FMRI. Those are the
package's identity, they appear in directory names, indexes and the
datastream header, and changing them needs pkgmk/pkgrepo on a Solaris host.
`pkginfo -l` and `pkg info` show the SocBlitz name, vendor and description.
"""
import io
import re
import sys
import tarfile


def _fit(text, length, label):
    """Pad with spaces (or trim) so `text` occupies exactly `length` bytes."""
    b = text.encode()
    if len(b) > length:
        b = b[:length]
        sys.stderr.write(f'  note: {label} trimmed to {length} bytes\n')
    return b + b' ' * (length - len(b))


# ---------------------------------------------------------------------------
# SVR4 datastream (.pkg)
# ---------------------------------------------------------------------------
def _cpio_walk(buf, start):
    """Yield (name, data_offset, size, entry_offset) for a newc/odc cpio."""
    p = start
    while True:
        magic = buf[p:p + 6]
        if magic in (b'070701', b'070702'):
            fields = [int(buf[p + 6 + i * 8: p + 14 + i * 8], 16) for i in range(13)]
            filesize, namesize = fields[6], fields[11]
            name_at = p + 110
            name = buf[name_at:name_at + namesize - 1].decode()
            data_at = (name_at + namesize + 3) // 4 * 4
            nxt = (data_at + filesize + 3) // 4 * 4
        elif magic == b'070707':
            namesize = int(buf[p + 59:p + 65], 8)
            filesize = int(buf[p + 65:p + 76], 8)
            name_at = p + 76
            name = buf[name_at:name_at + namesize - 1].decode()
            data_at = name_at + namesize
            nxt = data_at + filesize
        else:
            return
        if name == 'TRAILER!!!':
            return
        yield name, data_at, filesize, p
        p = nxt


def rebrand_svr4(src, dst, name, vendor, email, pstamp):
    buf = bytearray(open(src, 'rb').read())
    body = buf.index(b'# end of header\n') + len(b'# end of header\n')
    start = next(i for i in range(body, len(buf)) if buf[i:i + 6] in
                 (b'070701', b'070702', b'070707'))

    members = {n: (off, size) for n, off, size, _ in _cpio_walk(buf, start)}
    pkginfo_key = next(k for k in members if k.endswith('pkginfo'))
    pkgmap_key = next(k for k in members if k.endswith('pkgmap'))

    # ---- pkginfo: same length, new branding --------------------------------
    off, size = members[pkginfo_key]
    original = bytes(buf[off:off + size])
    text = original.decode()
    for key, value in (('EMAIL', email), ('VENDOR', vendor), ('PSTAMP', pstamp)):
        text = re.sub(rf'(?m)^{key}=.*$', f'{key}={value}', text)
    text = re.sub(r'(?ms)^NAME=.*?(?=^[A-Z]+=|\Z)', f'NAME={name}\n', text)
    new_pkginfo = _fit(text.rstrip('\n') + '\n', size, 'pkginfo')
    # keep the trailing newline after padding so the file still parses
    new_pkginfo = new_pkginfo[:-1] + b'\n'
    buf[off:off + size] = new_pkginfo
    checksum = sum(new_pkginfo)

    # ---- pkgmap: repair pkginfo's checksum, same length --------------------
    off, size = members[pkgmap_key]
    pkgmap = bytes(buf[off:off + size]).decode()
    def fix(m):
        line = f'{m.group(1)} i pkginfo {len(new_pkginfo)} {checksum} {m.group(2)}'
        return line
    new_map = re.sub(r'(?m)^(\d+) i pkginfo \d+ \d+ (\d+)$', fix, pkgmap)
    new_map_b = _fit(new_map, size, 'pkgmap')
    buf[off:off + size] = new_map_b
    open(dst, 'wb').write(bytes(buf))
    return len(new_pkginfo), checksum


# ---------------------------------------------------------------------------
# IPS archive (.p5p)
# ---------------------------------------------------------------------------
def rebrand_p5p(src, dst, summary, description, maintainer):
    """Rewrite the manifest's display attributes, preserving its exact size so
    every offset recorded in pkg5.index stays correct."""
    data = open(src, 'rb').read()
    tf = tarfile.open(fileobj=io.BytesIO(data))
    manifest = next(m for m in tf.getmembers()
                    if '/pkg/' in m.name and m.isfile())
    body = tf.extractfile(manifest).read().decode()
    size = len(body.encode())

    def setattr_(text, key, value):
        pat = rf'(?m)^set name={re.escape(key)} value=(".*?"|\S+)$'
        if re.search(pat, text):
            return re.sub(pat, f'set name={key} value="{value}"', text, count=1)
        return text

    new = setattr_(body, 'pkg.summary', summary)
    new = setattr_(new, 'pkg.description', description)
    new = setattr_(new, 'info.maintainer', maintainer)
    # The manifest cannot grow. If the branding needs more room than upstream
    # used, trim the description - the one field that is purely prose.
    delta = size - len(new.encode())
    if delta < 0:
        description = description[:max(0, len(description) + delta)].rstrip()
        new = setattr_(body, 'pkg.summary', summary)
        new = setattr_(new, 'pkg.description', description)
        new = setattr_(new, 'info.maintainer', maintainer)
        delta = size - len(new.encode())
        sys.stderr.write(f'  note: p5p description trimmed to "{description}"\n')
    if delta < 0:
        raise SystemExit('p5p: rebranded manifest still too long; shorten SOCBLITZ_NAME')
    # Pad inside the last rewritten value so the manifest keeps its length.
    new = re.sub(r'(?m)^(set name=info\.maintainer value=")(.*?)(")$',
                 lambda m: m.group(1) + m.group(2) + ' ' * delta + m.group(3), new, count=1)
    if len(new.encode()) != size:
        raise SystemExit(f'p5p: length mismatch ({len(new.encode())} != {size})')

    pos = data.find(body.encode())
    if pos < 0:
        raise SystemExit('p5p: manifest not found verbatim in the archive')
    out = bytearray(data)
    out[pos:pos + size] = new.encode()
    open(dst, 'wb').write(bytes(out))


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('src'); ap.add_argument('dst')
    ap.add_argument('--name'); ap.add_argument('--vendor'); ap.add_argument('--email')
    ap.add_argument('--pstamp'); ap.add_argument('--summary')
    ap.add_argument('--description'); ap.add_argument('--maintainer')
    a = ap.parse_args()
    if a.src.endswith('.p5p'):
        rebrand_p5p(a.src, a.dst, a.summary, a.description, a.maintainer)
    else:
        rebrand_svr4(a.src, a.dst, a.name, a.vendor, a.email, a.pstamp)
