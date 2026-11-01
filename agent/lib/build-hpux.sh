#!/usr/bin/env bash
# Builds the SocBlitz Agent HP-UX archive. Upstream ships HP-UX as a plain
# tarball of /var/ossec plus the /sbin/init.d service, installed with
# `tar -xzf ... -C /`; there is no package metadata to rebrand and no
# Digital Forensics build for ia64, so the archive is re-emitted with the SocBlitz
# name and a /var/ossec/socblitz/README explaining what it is. File contents,
# owners and modes are exactly upstream.
#
# build_hpux <src .tar.gz> <arch> <ignored>
build_hpux() {
  local src="$1" arch="$2"
  local out="${DIST}/${SOCBLITZ_PKG_NAME}-${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}-hpux-11v3-${arch}.tar.gz"
  python3 - "${src}" "${out}" <<'PY'
import io, os, sys, tarfile, time
src, out = sys.argv[1], sys.argv[2]
e = os.environ
readme = f"""{e['SOCBLITZ_NAME']} {e['WAZUH_VERSION']}-{e['WAZUH_REVISION']}socblitz{e['SOCBLITZ_PKG_REVISION']} for HP-UX 11.31 (ia64)
{e['SOCBLITZ_VENDOR']} - {e['SOCBLITZ_URL']}

{e['SOCBLITZ_DESCRIPTION']}

Install (as root):
    groupadd wazuh; useradd -g wazuh -d /var/ossec -s /usr/bin/false wazuh
    cd / && gzip -dc {os.path.basename(out)} | tar -xf -
    edit /var/ossec/etc/ossec.conf  (<server><address>your-socblitz-server</address>)
    /var/ossec/bin/wazuh-control start

This platform has no forensics client (no upstream build for HP-UX); the
agent itself is unaffected. Support: {e['SOCBLITZ_CONTACT']}
"""
with tarfile.open(src, 'r:gz') as a, tarfile.open(out, 'w:gz', compresslevel=9) as b:
    for m in a:
        b.addfile(m, a.extractfile(m) if m.isfile() else None)
    d = tarfile.TarInfo('/var/ossec/socblitz'); d.type = tarfile.DIRTYPE; d.mode = 0o750
    d.uname, d.gname, d.mtime = 'root', 'wazuh', int(time.time())
    b.addfile(d)
    f = tarfile.TarInfo('/var/ossec/socblitz/README'); data = readme.encode()
    f.size, f.mode, f.uname, f.gname, f.mtime = len(data), 0o640, 'root', 'wazuh', int(time.time())
    b.addfile(f, io.BytesIO(data))
PY
  [[ -s "${out}" ]] || return 1
  record "${out}" no
}
