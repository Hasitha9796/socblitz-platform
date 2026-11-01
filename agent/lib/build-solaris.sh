#!/usr/bin/env bash
# Builds the SocBlitz Agent Solaris packages. Digital Forensics publishes no Solaris
# client, so these are rebrand-only; the installed tree is exactly upstream.
#
#   Solaris 10 (.pkg, SVR4 datastream)  lib/svr4_rebrand.py - pkginfo NAME/
#                                        VENDOR/EMAIL/DESC/HOTLINE, pkgmap
#                                        checksum; PKG stays wazuh-agent
#   Solaris 11 (.p5p, IPS archive)      lib/p5p_rebrand.py  - manifest
#                                        pkg.summary/pkg.description/
#                                        info.maintainer; FMRI stays
#
# The package *identity* (PKG / FMRI) is kept on purpose: neither format has
# a "replaces" relation, so a renamed package would install beside, not
# over, a stock wazuh-agent. pkginfo(1)/pkg info show SocBlitz text either way.
#
# build_solaris <src> <arch label (sol10-i386|sol10-sparc|sol11-i386|sol11-sparc)> <ignored>
build_solaris() {
  local src="$1" arch="$2"
  local base="${SOCBLITZ_PKG_NAME}_v${WAZUH_VERSION}-${WAZUH_REVISION}socblitz${SOCBLITZ_PKG_REVISION}-${arch}"
  local out
  case "${src}" in
    *.pkg)
      out="${DIST}/${base}.pkg"
      python3 "${HERE}/lib/svr4_rebrand.py" "${src}" "${out}" \
        --name "${SOCBLITZ_SUMMARY}" --vendor "${SOCBLITZ_VENDOR}" \
        --email "$(sed -E "s/.*<(.*)>.*/\1/" <<<"${SOCBLITZ_CONTACT}")" --desc "${SOCBLITZ_DESCRIPTION}" || return 1
      # the stream must still be a valid pair of cpio archives
      ( set +o pipefail; dd if="${out}" bs=512 skip=1 2>/dev/null | cpio -it --quiet 2>/dev/null | grep pkginfo >/dev/null ) \
        || die "rebranded datastream is not readable: ${out}"
      ;;
    *.p5p)
      out="${DIST}/${base}.p5p"
      python3 "${HERE}/lib/p5p_rebrand.py" "${src}" "${out}" \
        --summary "${SOCBLITZ_NAME}" --description "${SOCBLITZ_SUMMARY}" --maintainer "${SOCBLITZ_CONTACT}" >/dev/null || return 1
      ;;
    *) warn "unknown Solaris package type: ${src}"; return 1 ;;
  esac
  record "${out}" no
}
