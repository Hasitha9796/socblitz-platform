#!/usr/bin/env python3
"""
Rewrite the human-readable string tags of an RPM header in place.

Why not rpmbuild: rebuilding a package from its extracted payload has to
re-derive every per-file attribute (modes, owners, config/ghost/noreplace
flags, capabilities, verify flags) and every scriptlet, and any mistake there
changes how the package behaves on the endpoint. Rewriting only the name and
branding tags leaves the file list, the scriptlets, the payload, the target
OS and the architecture bit-for-bit identical - which is exactly what
white-labelling should mean for a package we are not otherwise modifying.
It is also the only option for AIX, whose OS tag (aix6.1) rpmbuild on Linux
cannot produce.

The writer is self-checked: --selftest re-emits an untouched header and
compares it byte for byte with the original.

Layout handled: lead (96B) | signature header | padding to 8B | header |
payload. Both headers use the same structure, and the header's "immutable
region" trailer is regenerated when the data store moves.
"""
import hashlib
import struct
import sys

HEADER_MAGIC = b'\x8e\xad\xe8'
LEAD_SIZE = 96

# tag -> (name, type) for the strings we rewrite
TAG_NAME, TAG_VERSION, TAG_RELEASE = 1000, 1001, 1002
TAG_SUMMARY, TAG_DESCRIPTION = 1004, 1005
TAG_VENDOR, TAG_URL, TAG_PACKAGER = 1011, 1020, 1015
TAG_PROVIDENAME = 1047
TAG_ARCH = 1022
TAG_HEADERIMMUTABLE = 63

TYPE_NULL, TYPE_CHAR, TYPE_INT8, TYPE_INT16, TYPE_INT32, TYPE_INT64, \
    TYPE_STRING, TYPE_BIN, TYPE_STRING_ARRAY, TYPE_I18NSTRING = range(10)

ALIGN = {TYPE_INT16: 2, TYPE_INT32: 4, TYPE_INT64: 8}


class Header:
    def __init__(self, blob, offset):
        magic = blob[offset:offset + 3]
        if magic != HEADER_MAGIC:
            raise ValueError(f'not an rpm header at {offset}: {magic!r}')
        self.version = blob[offset + 3]
        self.reserved = blob[offset + 4:offset + 8]
        nindex, hsize = struct.unpack('>II', blob[offset + 8:offset + 16])
        self.entries = []
        base = offset + 16
        for i in range(nindex):
            tag, typ, off, cnt = struct.unpack('>iIiI', blob[base + i * 16: base + i * 16 + 16])
            self.entries.append([tag, typ, off, cnt])
        self.store = blob[base + nindex * 16: base + nindex * 16 + hsize]
        self.total = 16 + nindex * 16 + hsize
        self.offset = offset

    # ---- reading -----------------------------------------------------------
    def _raw(self, entry):
        tag, typ, off, cnt = entry
        if typ in (TYPE_STRING, TYPE_I18NSTRING, TYPE_STRING_ARRAY):
            out, p = [], off
            for _ in range(cnt):
                end = self.store.index(b'\0', p)
                out.append(self.store[p:end])
                p = end + 1
            return out
        if typ == TYPE_BIN:
            return [self.store[off:off + cnt]]
        size = {TYPE_CHAR: 1, TYPE_INT8: 1, TYPE_INT16: 2, TYPE_INT32: 4, TYPE_INT64: 8}.get(typ, 1)
        return [self.store[off:off + cnt * size]]

    def get(self, tag):
        for e in self.entries:
            if e[0] == tag:
                return self._raw(e)
        return None

    def get_str(self, tag):
        v = self.get(tag)
        return v[0].decode('utf-8', 'replace') if v else None

    def set_str(self, tag, value):
        """Replace a STRING/I18NSTRING tag's value (count is preserved)."""
        for e in self.entries:
            if e[0] == tag:
                if e[1] not in (TYPE_STRING, TYPE_I18NSTRING):
                    raise ValueError(f'tag {tag} is not a string')
                self._values[id(e)] = [value.encode()] * e[3]
                return True
        return False

    def set_str_array_item(self, tag, index, value):
        for e in self.entries:
            if e[0] == tag:
                vals = list(self._values.get(id(e)) or self._raw(e))
                vals[index] = value.encode()
                self._values[id(e)] = vals
                return True
        return False

    # ---- writing -----------------------------------------------------------
    def build(self):
        """Re-emit the header. Entry order is preserved; the data store is
        rebuilt so changed strings of a different length are fine."""
        entries = self.entries
        # The immutable region (if present) must stay the first entry and its
        # trailer goes last in the store, so handle it separately.
        region = next((e for e in entries if e[0] == TAG_HEADERIMMUTABLE), None)
        body = [e for e in entries if e is not region]

        store = bytearray()
        new_entries = []
        for e in body:
            tag, typ, _, cnt = e
            vals = self._values.get(id(e))
            if typ in (TYPE_STRING, TYPE_I18NSTRING, TYPE_STRING_ARRAY):
                data = b''.join(v + b'\0' for v in (vals if vals is not None else self._raw(e)))
            else:
                data = (vals[0] if vals is not None else self._raw(e)[0])
            pad = ALIGN.get(typ, 1)
            while len(store) % pad:
                store.append(0)
            new_entries.append([tag, typ, len(store), cnt])
            store += data

        if region is not None:
            # Trailer sits at the end of the store and points back over the
            # index: count is the region size, offset the negative index span.
            n_index = len(new_entries) + 1
            trailer_off = len(store)
            trailer = struct.pack('>iIiI', TAG_HEADERIMMUTABLE, TYPE_BIN,
                                  -(n_index * 16), 16)
            store += trailer
            new_entries.insert(0, [TAG_HEADERIMMUTABLE, TYPE_BIN, trailer_off, 16])

        out = bytearray()
        out += HEADER_MAGIC + bytes([self.version]) + self.reserved
        out += struct.pack('>II', len(new_entries), len(store))
        for tag, typ, off, cnt in new_entries:
            out += struct.pack('>iIiI', tag, typ, off, cnt)
        out += store
        return bytes(out)

    _values = None


def load(path):
    blob = open(path, 'rb').read()
    if blob[:4] != b'\xed\xab\xee\xdb':
        raise ValueError('not an rpm (bad lead magic)')
    sig = Header(blob, LEAD_SIZE)
    sig._values = {}
    end = LEAD_SIZE + sig.total
    end += (8 - (end % 8)) % 8          # signature header is padded to 8 bytes
    hdr = Header(blob, end)
    hdr._values = {}
    payload = blob[end + hdr.total:]
    return blob, sig, hdr, payload, end


def emit(path, blob, sig, hdr, payload, hdr_start):
    """Write lead + regenerated signature + header + payload.

    The signature header carries digests over everything after it, so it is
    rebuilt from scratch with the three tags rpm needs for an unsigned
    package: payload+header size, MD5 of header+payload, SHA1/SHA256 of the
    header. Any OpenPGP signature the original carried is dropped - the
    package is no longer the one that was signed, and claiming otherwise
    would be worse than shipping it unsigned.
    """
    new_hdr = hdr.build()
    body = new_hdr + payload

    SIG_SIZE, SIG_MD5, SIG_SHA1, SIG_SHA256, SIG_PAYLOADSIZE = 1000, 1004, 269, 273, 1007
    entries, store = [], bytearray()

    def add(tag, typ, data, cnt):
        pad = ALIGN.get(typ, 1)
        while len(store) % pad:
            store.append(0)
        entries.append((tag, typ, len(store), cnt))
        store.extend(data)

    add(SIG_SIZE, TYPE_INT32, struct.pack('>I', len(body)), 1)
    add(SIG_SHA1, TYPE_STRING, hashlib.sha1(new_hdr).hexdigest().encode() + b'\0', 1)
    add(SIG_SHA256, TYPE_STRING, hashlib.sha256(new_hdr).hexdigest().encode() + b'\0', 1)
    add(SIG_MD5, TYPE_BIN, hashlib.md5(body).digest(), 16)

    out = bytearray(blob[:LEAD_SIZE])
    out += HEADER_MAGIC + b'\x01' + b'\0' * 4
    out += struct.pack('>II', len(entries), len(store))
    for tag, typ, off, cnt in entries:
        out += struct.pack('>iIiI', tag, typ, off, cnt)
    out += store
    while len(out) % 8:
        out.append(0)
    out += body
    open(path, 'wb').write(bytes(out))


def selftest(path):
    blob, sig, hdr, payload, start = load(path)
    rebuilt = hdr.build()
    original = blob[start:start + hdr.total]
    ok = rebuilt == original
    print(f'{"OK  " if ok else "FAIL"} header round-trip {path}'
          f' ({len(original)} bytes)')
    if not ok:
        for i, (a, b) in enumerate(zip(original, rebuilt)):
            if a != b:
                print(f'  first difference at {i}: {a:02x} != {b:02x}')
                break
        print(f'  sizes: {len(original)} vs {len(rebuilt)}')
    return ok


def rebrand(src, dst, name=None, version=None, release=None, summary=None,
            description=None, vendor=None, url=None, packager=None, arch=None):
    blob, sig, hdr, payload, start = load(src)
    old_name = hdr.get_str(TAG_NAME)
    if name:
        hdr.set_str(TAG_NAME, name)
        # NAME appears again as the package's own Provides; keep them in step.
        prov = hdr.get(TAG_PROVIDENAME) or []
        for i, p in enumerate(prov):
            if p.decode() == old_name:
                hdr.set_str_array_item(TAG_PROVIDENAME, i, name)
    for tag, val in ((TAG_VERSION, version), (TAG_RELEASE, release),
                     (TAG_SUMMARY, summary), (TAG_DESCRIPTION, description),
                     (TAG_VENDOR, vendor), (TAG_URL, url), (TAG_PACKAGER, packager),
                     (TAG_ARCH, arch)):
        if val:
            hdr.set_str(tag, val)
    emit(dst, blob, sig, hdr, payload, start)


if __name__ == '__main__':
    if sys.argv[1] == '--selftest':
        sys.exit(0 if all([selftest(p) for p in sys.argv[2:]]) else 1)
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('src'); ap.add_argument('dst')
    for o in ('name', 'version', 'release', 'summary', 'description', 'vendor', 'url', 'packager', 'arch'):
        ap.add_argument('--' + o)
    a = ap.parse_args()
    rebrand(a.src, a.dst, a.name, a.version, a.release, a.summary,
            a.description, a.vendor, a.url, a.packager, a.arch)
