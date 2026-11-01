#!/usr/bin/env bash
# Repacks an official wazuh-agent .deb as a SocBlitz Agent .deb.
#
# What changes: the control metadata (package name, vendor, description,
# homepage), an added /var/ossec/socblitz payload with the forensics client, a
# socblitz-agent.service systemd alias, and post-install/pre-remove hooks that
# manage the forensics service. What does NOT change: the installed file tree
# (/var/ossec), the wazuh-agent.service unit, and every maintainer script the
# upstream package ships — ours are appended, never rewritten, so agent
# behaviour and manager-driven upgrades are exactly as upstream.
#
# build_deb <src .deb> <arch> <velociraptor arch or empty>
build_deb() {
  local src="$1" arch="$2" vrarch="${3:-}"
  local work; work="$(mktemp -d)"
  local root="${work}/root" ctrl="${work}/ctrl"
  mkdir -p "${root}" "${ctrl}"

  dpkg-deb -x "${src}" "${root}"
  dpkg-deb -e "${src}" "${ctrl}"

  local forensics=no
  if [[ -n "${vrarch}" ]] && stage_forensics "${root}" linux "${vrarch}"; then
    forensics=yes
  fi

  # systemd alias so operators can use the product name; the real unit keeps
  # its upstream name because the manager's remote-upgrade flow refers to it.
  if [[ -d "${root}/lib/systemd/system" || -d "${root}/usr/lib/systemd/system" ]]; then
    local unitdir="${root}/lib/systemd/system"
    [[ -d "${unitdir}" ]] || unitdir="${root}/usr/lib/systemd/system"
    if [[ -f "${unitdir}/wazuh-agent.service" ]]; then
      ln -sf wazuh-agent.service "${unitdir}/socblitz-agent.service"
    fi
  fi

  # ---- control -------------------------------------------------------------
  python3 - "${ctrl}/control" "${arch}" "${forensics}" <<'PY'
import sys, re
path, arch, forensics = sys.argv[1], sys.argv[2], sys.argv[3]
import os
name    = os.environ['SOCBLITZ_PKG_NAME']
vendor  = os.environ['SOCBLITZ_VENDOR']
contact = os.environ['SOCBLITZ_CONTACT']
url     = os.environ['SOCBLITZ_URL']
summary = os.environ['SOCBLITZ_SUMMARY']
body    = os.environ['SOCBLITZ_DESCRIPTION']
ver     = f"{os.environ['WAZUH_VERSION']}-{os.environ['WAZUH_REVISION']}socblitz{os.environ['SOCBLITZ_PKG_REVISION']}"

fields, order = {}, []
for line in open(path):
    if line[:1] in (' ', '\t') and order:      # continuation
        fields[order[-1]] += line
    elif ':' in line:
        k, v = line.split(':', 1)
        if k not in fields: order.append(k)
        fields[k] = v.strip() + '\n'

wrapped = '\n'.join(' ' + l for l in __import__('textwrap').wrap(body, 72))
extra = "" if forensics == "yes" else \
    "\n .\n No forensics client is bundled for this architecture (upstream\n Digital Forensics publishes no build for it); the agent is unaffected."

fields['Package']     = name + '\n'
fields['Version']     = ver + '\n'
fields['Maintainer']  = contact + '\n'
fields['Homepage']    = url + '\n'
fields['Description'] = f"{summary}\n{wrapped}{extra}\n"
# Take over from a previously installed stock agent instead of colliding: the
# file tree is identical, so replacing it in place is exactly right.
fields['Provides']    = 'wazuh-agent\n'
fields['Replaces']    = 'wazuh-agent\n'
fields['Conflicts']   = (fields.get('Conflicts', '').strip().rstrip(',') + ', wazuh-agent').lstrip(', ') + '\n'
fields['Breaks']      = (fields.get('Breaks', '').strip().rstrip(',') + ', wazuh-agent').lstrip(', ') + '\n'
for k in ('Provides', 'Replaces'):
    if k not in order: order.append(k)

with open(path, 'w') as f:
    for k in order:
        f.write(f"{k}: {fields[k]}" if not fields[k].startswith(' ') else f"{k}:{fields[k]}")
PY

  # ---- maintainer scripts: splice our hooks in, keep upstream's intact ------
  # (in front of upstream's trailing "exit 0" - see splice_hook)
  if [[ "${forensics}" == "yes" ]]; then
    [[ -f "${ctrl}/postinst" ]] || { printf '#!/bin/sh\nset -e\n' > "${ctrl}/postinst"; chmod 0755 "${ctrl}/postinst"; }
    splice_hook "${ctrl}/postinst" "$(forensics_postinst_hook deb)"
    [[ -f "${ctrl}/prerm" ]] || { printf '#!/bin/sh\nset -e\n' > "${ctrl}/prerm"; chmod 0755 "${ctrl}/prerm"; }
    splice_hook "${ctrl}/prerm" "$(forensics_prerm_hook deb)"
  fi
  # `set -e` + a hook that legitimately returns non-zero would abort dpkg, so
  # every hook line above already ends in "|| true"-style guards.

  # md5sums must match the payload we actually ship.
  ( cd "${root}" && find . -type f -printf '%P\0' | sort -z | xargs -0 md5sum > "${ctrl}/md5sums" ) 2>/dev/null || true

  local out="${DIST}/${SOCBLITZ_PKG_NAME}_${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}_${arch}.deb"
  mkdir -p "${work}/pkg/DEBIAN"
  cp -a "${root}/." "${work}/pkg/"
  cp -a "${ctrl}/." "${work}/pkg/DEBIAN/"
  fakeroot dpkg-deb --build -Zxz -z6 "${work}/pkg" "${out}" >/dev/null
  rm -rf "${work}"
  record "${out}" "${forensics}"
}
