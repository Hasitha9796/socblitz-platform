#!/usr/bin/env bash
# Builds the SocBlitz Agent RPMs (Linux and AIX).
#
# Two paths, chosen by whether the package gains files:
#   * forensics architectures (x86_64, aarch64) are rebuilt with rpmbuild from
#     the extracted payload plus /var/ossec/socblitz, using a spec reconstructed
#     from the original package (rpm_spec_from.py) so every file attribute and
#     scriptlet survives;
#   * every other architecture - including AIX, whose aix6.1 OS tag rpmbuild
#     on Linux cannot emit - only needs new branding, so the header strings are
#     rewritten in place (rpm_rebrand.py) and the payload is untouched.

_rpm_rebrand_only() {
  local src="$1" out="$2"
  python3 "${HERE}/lib/rpm_rebrand.py" "${src}" "${out}" \
    --name "${SOCBLITZ_PKG_NAME}" \
    --release "${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}" \
    --summary "${SOCBLITZ_SUMMARY}" \
    --description "${SOCBLITZ_DESCRIPTION}" \
    --vendor "${SOCBLITZ_VENDOR}" \
    --url "${SOCBLITZ_URL}" \
    --packager "${SOCBLITZ_CONTACT}"
  rpm -qp --nosignature "${out}" >/dev/null 2>&1 || die "rebranded rpm does not parse: ${out}"
}

_rpm_rebuild_with_forensics() {
  local src="$1" arch="$2" vrarch="$3" out_dir="$4"
  local work; work="$(mktemp -d)"
  local root="${work}/root"
  mkdir -p "${root}" "${work}/rpmbuild"/{BUILD,RPMS,SOURCES,SPECS,BUILDROOT}

  ( cd "${root}" && rpm2cpio "${src}" | cpio -idmu --quiet )
  stage_forensics "${root}" linux "${vrarch}" || { rm -rf "${work}"; return 1; }

  # systemd alias under whichever unit dir this package uses
  local unitdir
  for d in usr/lib/systemd/system lib/systemd/system; do
    [[ -f "${root}/${d}/wazuh-agent.service" ]] && unitdir="${d}" && break
  done
  # the hooks are read from the environment while cfg.json is written
  SOCBLITZ_POST_HOOK="$(forensics_postinst_hook rpm)" SOCBLITZ_PREUN_HOOK="$(forensics_prerm_hook rpm)" \
  python3 - "${work}/cfg.json" "${src}" "${root}" "${arch}" "${unitdir:-}" <<'PY'
import json, os, sys
cfg_path, src, root, arch, unitdir = sys.argv[1:6]
extra = [
    ["/var/ossec/socblitz", "0750", "root", "wazuh", True],
    ["/var/ossec/socblitz/socblitz-forensics", "0750", "root", "wazuh", False],
    ["/var/ossec/socblitz/socblitz-forensics-service.sh", "0750", "root", "wazuh", False],
    ["/var/ossec/socblitz/forensics.config.yaml", "0640", "root", "wazuh", False],
]
if unitdir:
    # symlink: rpm ignores an explicit mode on one, so don't set it
    extra.append(["/" + unitdir + "/socblitz-agent.service", "-", "root", "root", False])
json.dump({
    "pkg": src, "out_spec": os.path.join(os.path.dirname(cfg_path), "socblitz-agent.spec"),
    "buildroot": root, "name": os.environ["SOCBLITZ_PKG_NAME"],
    "version": os.environ["WAZUH_VERSION"],
    "release": os.environ["WAZUH_REVISION"] + "socblitz" + os.environ["SOCBLITZ_PKG_REVISION"],
    "build_arch": "noarch",
    "summary": os.environ["SOCBLITZ_SUMMARY"], "description": os.environ["SOCBLITZ_DESCRIPTION"],
    "vendor": os.environ["SOCBLITZ_VENDOR"], "url": os.environ["SOCBLITZ_URL"],
    "packager": os.environ["SOCBLITZ_CONTACT"], "extra_files": extra,
    "post_extra": os.environ.get("SOCBLITZ_POST_HOOK", ""),
    "preun_extra": os.environ.get("SOCBLITZ_PREUN_HOOK", ""),
}, open(cfg_path, "w"))
PY
  # symlink for the service alias (rpmbuild picks it up from the buildroot)
  [[ -n "${unitdir:-}" ]] && ln -sf wazuh-agent.service "${root}/${unitdir}/socblitz-agent.service"

  python3 "${HERE}/lib/rpm_spec_from.py" "${work}/cfg.json"

  # Built as noarch and stamped afterwards: rpmbuild on an x86_64 host refuses
  # to --target an architecture it has no compat entry for (aarch64 here), and
  # the payload is prebuilt binaries either way, so the arch is metadata only.
  rpmbuild --define "_topdir ${work}/rpmbuild" \
           --define "_buildrootdir ${work}/rpmbuild/BUILDROOT" \
           -bb "${work}/socblitz-agent.spec" >"${work}/build.log" 2>&1 || {
    warn "rpmbuild failed; tail of log:"; tail -25 "${work}/build.log" >&2; rm -rf "${work}"; return 1; }

  local built; built="$(find "${work}/rpmbuild/RPMS" -name '*.rpm' | head -1)"
  [[ -n "${built}" ]] || { rm -rf "${work}"; return 1; }
  local out="${out_dir}/${SOCBLITZ_PKG_NAME}-${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}.${arch}.rpm"
  python3 "${HERE}/lib/rpm_rebrand.py" "${built}" "${out}" --arch "${arch}"
  rpm -qp --nosignature "${out}" >/dev/null 2>&1 || { rm -rf "${work}"; return 1; }
  echo "${out}"
  rm -rf "${work}"
}

# build_rpm <src> <arch> <velociraptor arch or empty>
build_rpm() {
  local src="$1" arch="$2" vrarch="${3:-}"
  local out
  if [[ -n "${vrarch}" ]]; then
    out="$(_rpm_rebuild_with_forensics "${src}" "${arch}" "${vrarch}" "${DIST}")" || return 1
    record "${out}" yes
  else
    out="${DIST}/${SOCBLITZ_PKG_NAME}-${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}.${arch}.rpm"
    _rpm_rebrand_only "${src}" "${out}"
    record "${out}" no
  fi
}

# AIX ships an rpm too; it only ever takes the rebrand path.
build_aix() {
  local src="$1" arch="$2"
  local out="${DIST}/${SOCBLITZ_PKG_NAME}-${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}.aix.${arch}.rpm"
  _rpm_rebrand_only "${src}" "${out}"
  record "${out}" no
}
