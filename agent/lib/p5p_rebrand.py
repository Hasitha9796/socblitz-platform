#!/usr/bin/env python3
"""
Rebrands a Solaris 11 IPS package archive (.p5p) without pkg(5) tooling.

    p5p_rebrand.py <in.p5p> <out.p5p> --summary S --description D --maintainer M

A p5p is a tar archive whose first member, pkg5.index.0.gz, indexes every
other member by byte offset (relative to the end of the index member) so
pkg(5) can seek without scanning:

    <name>\\0<offset>\\0<entry size>\\0<file size>\\0<typeflag>\\0\\n

Only the package manifest changes (its pkg.summary / pkg.description /
info.maintainer "set" actions), but that shifts every later member, so the
archive is rewritten in the same order and the index regenerated from the
actual offsets. The FMRI (publisher and package name) is kept so `pkg
update` treats this as the same package as the stock wazuh-agent. The
content files are hashed by pkg(5) and are copied untouched.
"""
import argparse
import gzip
import io
import os
import re
import tarfile

BLOCK = 512


def quote(v):
    return '"' + v.replace('"', '\\"') + '"' if re.search(r'[\s"]', v) else v


def rebrand_manifest(text, a):
    repl = {'pkg.summary': a.summary, 'pkg.description': a.description, 'info.maintainer': a.maintainer}
    out, n = [], 0
    for line in text.splitlines():
        m = re.match(r'set name=(pkg\.summary|pkg\.description|info\.maintainer) value=', line)
        if m:
            out.append(f'set name={m.group(1)} value={quote(repl[m.group(1)])}')
            n += 1
        else:
            out.append(line)
    if n == 0:
        raise SystemExit('manifest has no pkg.summary/pkg.description actions')
    return '\n'.join(out) + '\n'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('src'); ap.add_argument('out')
    for k in ('summary', 'description', 'maintainer'):
        ap.add_argument('--' + k, required=True)
    a = ap.parse_args()

    src = tarfile.open(a.src, 'r:')
    members = src.getmembers()
    if not members or members[0].name != 'pkg5.index.0.gz':
        raise SystemExit('not a p5p archive (first member is not pkg5.index.0.gz)')

    # 1. Body: every member but the index, same order, manifest rewritten.
    body_path = a.out + '.body'
    body = tarfile.open(body_path, 'w:', format=tarfile.PAX_FORMAT)
    manifests = 0
    for m in members[1:]:
        if m.isfile() and re.match(r'publisher/[^/]+/pkg/[^/]+/[^/]+$', m.name):
            data = rebrand_manifest(src.extractfile(m).read().decode(), a).encode()
            m.size = len(data)
            body.addfile(m, io.BytesIO(data))
            manifests += 1
        elif m.isfile():
            body.addfile(m, src.extractfile(m))
        else:
            body.addfile(m)
    body.close()
    if manifests != 1:
        raise SystemExit(f'expected exactly one manifest, found {manifests}')

    # 2. Index from the body's real layout. Offsets are body-relative, which
    #    is exactly "relative to the end of the index member".
    lines = []
    with tarfile.open(body_path, 'r:') as t:
        ms = t.getmembers()
        for i, m in enumerate(ms):
            data_end = m.offset_data + m.size + (-m.size % BLOCK)
            entry_size = (ms[i + 1].offset if i + 1 < len(ms) else data_end) - m.offset
            lines.append(f'{m.name}\0{m.offset}\0{entry_size}\0{m.size}\0{m.type.decode()}\0\n')
    idx = gzip.compress(''.join(lines).encode(), mtime=0)

    # 3. Final archive = index member + body, byte for byte. In 'w:' mode
    #    addfile() writes header, data and padding straight through, so the
    #    BytesIO holds exactly the member (close() would add end blocks).
    head = io.BytesIO()
    ti = tarfile.TarInfo('pkg5.index.0.gz')
    ti.size, ti.mode, ti.mtime = len(idx), 0o644, members[0].mtime
    tarfile.open(fileobj=head, mode='w:', format=tarfile.PAX_FORMAT).addfile(ti, io.BytesIO(idx))
    with open(a.out, 'wb') as f:
        f.write(head.getvalue())
        with open(body_path, 'rb') as b:
            while chunk := b.read(1 << 20):
                f.write(chunk)
    os.unlink(body_path)

    # 4. Read it back the way pkg(5) does: seek to every indexed offset.
    with open(a.out, 'rb') as f:
        first = tarfile.open(fileobj=f, mode='r:')
        idx_m = first.next()
        base = idx_m.offset_data + idx_m.size + (-idx_m.size % BLOCK)
        n = 0
        for line in gzip.decompress(first.extractfile(idx_m).read()).decode().splitlines():
            name, off, esize, size, tflag, _ = line.split('\0')
            f.seek(base + int(off))
            t = tarfile.open(fileobj=f, mode='r:')
            m = t.next()
            if m.name != name or m.size != int(size):
                raise SystemExit(f'index mismatch for {name}')
            n += 1
    print(f'{a.out}: {n} members indexed')


if __name__ == '__main__':
    main()
