#!/usr/bin/env bash
# Shared helpers for the SocBlitz Agent package builders.
# Sourced by build-socblitz-agents.sh; not meant to be run on its own.

log()  { echo "[socblitz-agent-build] $*" >&2; }
warn() { echo "[socblitz-agent-build] WARNING: $*" >&2; }
die()  { echo "[socblitz-agent-build] ERROR: $*" >&2; exit 1; }

need() { command -v "$1" >/dev/null 2>&1 || die "missing tool: $1 ($2)"; }

# fetch <url> <dest> — cached download
fetch() {
  local url="$1" dst="$2"
  if [[ ! -s "${dst}" ]]; then
    log "downloading $(basename "${dst}")"
    curl -fsL --retry 3 -o "${dst}.part" "${url}" || return 1
    mv "${dst}.part" "${dst}"
  fi
  printf '%s' "${dst}"
}

# velociraptor_for <os> <arch> — path to the repacked client for a platform,
# or empty when Digital Forensics publishes no binary for it. The bundle is built by
# ../forensics-server/build-agent-bundle.sh and already carries the server config.
velociraptor_for() {
  local os="$1" arch="$2" f=""
  case "${os}/${arch}" in
    linux/x86_64|linux/amd64)   f="${VR_BUNDLE}/velociraptor-client-linux-amd64" ;;
    linux/aarch64|linux/arm64)  f="${VR_BUNDLE}/velociraptor-client-linux-arm64" ;;
    darwin/x86_64|darwin/intel64) f="${VR_BUNDLE}/velociraptor-client-darwin-amd64" ;;
    darwin/arm64)               f="${VR_BUNDLE}/velociraptor-client-darwin-arm64" ;;
    windows/x86_64|windows/amd64) f="${VR_BUNDLE}/velociraptor-client-windows-amd64.exe" ;;
    windows/i386|windows/x86)   f="${VR_BUNDLE}/velociraptor-client-windows-386.exe" ;;
    *) return 0 ;;
  esac
  [[ -s "${f}" ]] && printf '%s' "${f}"
}

# stage_forensics <payload root> <os> <arch>
# Drops the forensics client + its config under /var/ossec/socblitz (Unix layout) so
# one SocBlitz Agent package carries both halves. Returns 1 when this platform has
# no Digital Forensics build, so callers can label the package accordingly.
stage_forensics() {
  local root="$1" os="$2" arch="$3"
  local bin; bin="$(velociraptor_for "${os}" "${arch}")"
  [[ -n "${bin}" ]] || return 1
  install -d -m 0750 "${root}/var/ossec/socblitz"
  install -m 0750 "${bin}" "${root}/var/ossec/socblitz/socblitz-forensics"
  install -m 0640 "${VR_BUNDLE}/client.config.yaml" "${root}/var/ossec/socblitz/forensics.config.yaml"
  install -m 0755 "${PAYLOAD_DIR}/socblitz-forensics-service.sh" "${root}/var/ossec/socblitz/socblitz-forensics-service.sh"
  return 0
}

# Shell fragments spliced into a package's post-install / pre-remove scripts.
# Idempotent, and never fail the agent install: forensics is an add-on, the
# agent is the point. The guard on $1 follows each format's convention so an
# in-place upgrade leaves the running service alone (the new package's
# post-install re-registers it anyway):
#   deb  postinst $1 = configure          prerm $1 = remove | purge
#   rpm  %post    $1 = 1 (install) or 2   %preun $1 = 0 (last instance removed)
forensics_postinst_hook() {
  local fmt="${1:-deb}" guard
  case "${fmt}" in deb) guard='[ "$1" = "configure" ]' ;; *) guard='[ "$1" -ge 1 ]' ;; esac
  cat <<HOOK

# ---- SocBlitz Digital Forensics endpoint service -------------------------
# Added by the SocBlitz Agent build. Failure here must not fail the agent install.
if ${guard} && [ -x /var/ossec/socblitz/socblitz-forensics-service.sh ]; then
    /var/ossec/socblitz/socblitz-forensics-service.sh install \\
        || echo "SocBlitz: forensics service could not be installed; the agent is unaffected." >&2
fi
HOOK
}

forensics_prerm_hook() {
  local fmt="${1:-deb}" guard
  case "${fmt}" in deb) guard='{ [ "$1" = "remove" ] || [ "$1" = "purge" ]; }' ;; *) guard='[ "$1" -eq 0 ]' ;; esac
  cat <<HOOK

# ---- SocBlitz Digital Forensics endpoint service -------------------------
if ${guard} && [ -x /var/ossec/socblitz/socblitz-forensics-service.sh ]; then
    /var/ossec/socblitz/socblitz-forensics-service.sh remove || true
fi
HOOK
}

# splice_hook <script> <hook text>
# Upstream maintainer scripts end in "exit 0"; text appended after that would
# never run, so the hook goes in front of a trailing exit (or at the end).
splice_hook() {
  python3 - "$1" "$2" <<'PY'
import re, sys
path, hook = sys.argv[1], sys.argv[2]
s = open(path).read()
m = re.search(r'\n[ \t]*exit[ \t]+0[ \t]*\n?\s*\Z', s)
if m:
    s = s[:m.start()] + '\n' + hook.rstrip('\n') + '\n' + s[m.start():]
else:
    s = s.rstrip('\n') + '\n' + hook.rstrip('\n') + '\n'
open(path, 'w').write(s)
PY
}
