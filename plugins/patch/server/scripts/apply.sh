#!/bin/sh
# SocBlitz patch apply (Linux / macOS). Args file (argv[1], JSON):
#   {"mode":"all"|"security"|"selected", "packages":["name",...]}
# Prints ONE JSON document: { ok, rc, pkg_manager, installed:[{name,from,to}], failed:[name],
#   reboot_required, log } - log is the tail of the package manager output.
set -u
ARGS="${1:-}"
TMP="${TMPDIR:-/tmp}/socblitz-patch-apply.$$"; mkdir -p "$TMP"; trap 'rm -rf "$TMP"' EXIT
LOG="$TMP/log"; : > "$LOG"
MODE="$(sed -n 's/.*"mode"[[:space:]]*:[[:space:]]*"\([a-z]*\)".*/\1/p' "$ARGS" 2>/dev/null | head -1)"
[ -z "$MODE" ] && MODE="security"
# packages: one per line, only characters a package name may contain
PKGS="$TMP/pkgs"
sed -n 's/.*"packages"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' "$ARGS" 2>/dev/null | tr ',' '\n' | sed 's/^[[:space:]]*"//; s/"[[:space:]]*$//' | grep -E '^[A-Za-z0-9][A-Za-z0-9.+:~_-]*$' > "$PKGS" || true
if [ "$MODE" = "selected" ] && [ ! -s "$PKGS" ]; then printf '{"ok":false,"rc":2,"pkg_manager":"","installed":[],"failed":[],"reboot_required":false,"log":"no packages selected"}\n'; exit 0; fi

jesc() { printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" -e "s/$(printf '\r')/\\\\r/g" | tr '\n' '\001' | sed "s/$(printf '\001')/\\\\n/g"; }
export DEBIAN_FRONTEND=noninteractive LC_ALL=C LANG=C
PM=""; RC=0; REBOOT=false
BEFORE="$TMP/before"; AFTER="$TMP/after"

# version snapshot: "name version" for every installed package (dpkg/rpm), or the selected ones
snap() {
  case "$PM" in
    apt) dpkg-query -W -f '${Package} ${Version} ${Status}\n' 2>/dev/null | awk '$NF=="installed" {print $1, $2}' | sort ;;
    dnf|yum|zypper) rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\n' 2>/dev/null | sort ;;
    apk) apk info -v 2>/dev/null | sed 's/-\([0-9][^-]*-r[0-9]*\)$/ \1/' | sort ;;
    softwareupdate) : ;;
  esac
}

if [ "$(uname -s)" = "Darwin" ]; then
  PM="softwareupdate"
  if [ "$MODE" = "selected" ]; then
    args=""; while read -r p; do args="$args \"$p\""; done < "$PKGS"
    eval "softwareupdate -i $args" >> "$LOG" 2>&1; RC=$?
  elif [ "$MODE" = "security" ]; then softwareupdate -i -r >> "$LOG" 2>&1; RC=$?
  else softwareupdate -i -a >> "$LOG" 2>&1; RC=$?; fi
  grep -qi 'restart' "$LOG" && REBOOT=true
elif command -v apt-get >/dev/null 2>&1; then
  PM="apt"; snap > "$BEFORE"
  apt-get -qq update >> "$LOG" 2>&1 || true
  APT="apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
  case "$MODE" in
    all) $APT dist-upgrade >> "$LOG" 2>&1; RC=$? ;;
    security)
      # packages whose candidate comes from a security archive
      apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null | grep '^Inst ' | grep -E -- '-security|Debian-Security' | awk '{print $2}' | sort -u > "$PKGS"
      if [ -s "$PKGS" ]; then $APT install --only-upgrade $(paste -sd' ' "$PKGS") >> "$LOG" 2>&1; RC=$?; else echo "no security updates pending" >> "$LOG"; fi ;;
    selected) $APT install --only-upgrade $(paste -sd' ' "$PKGS") >> "$LOG" 2>&1; RC=$? ;;
  esac
  snap > "$AFTER"
  { [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; } && REBOOT=true
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  if command -v dnf >/dev/null 2>&1; then PM="dnf"; else PM="yum"; fi
  snap > "$BEFORE"
  case "$MODE" in
    all) $PM -y upgrade >> "$LOG" 2>&1; RC=$? ;;
    security) $PM -y upgrade --security >> "$LOG" 2>&1; RC=$? ;;
    selected) $PM -y upgrade $(paste -sd' ' "$PKGS") >> "$LOG" 2>&1; RC=$? ;;
  esac
  snap > "$AFTER"
  if command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1 || REBOOT=true
  else newest="$(rpm -q kernel --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null | sort -V | tail -1)"; [ -n "$newest" ] && [ "$newest" != "$(uname -r)" ] && REBOOT=true; fi
elif command -v zypper >/dev/null 2>&1; then
  PM="zypper"; snap > "$BEFORE"
  case "$MODE" in
    all) zypper -n up >> "$LOG" 2>&1; RC=$? ;;
    security) zypper -n patch --category security >> "$LOG" 2>&1; RC=$? ;;
    selected) zypper -n up $(paste -sd' ' "$PKGS") >> "$LOG" 2>&1; RC=$? ;;
  esac
  snap > "$AFTER"
  zypper -n -q needs-rebooting >/dev/null 2>&1; [ $? -eq 102 ] && REBOOT=true
elif command -v apk >/dev/null 2>&1; then
  PM="apk"; snap > "$BEFORE"
  case "$MODE" in
    selected) apk upgrade $(paste -sd' ' "$PKGS") >> "$LOG" 2>&1; RC=$? ;;
    *) apk upgrade >> "$LOG" 2>&1; RC=$? ;;
  esac
  snap > "$AFTER"
else
  echo "no supported package manager" >> "$LOG"; RC=127
fi

# installed = version changed between snapshots; failed = selected but unchanged (selected mode)
INST="$TMP/inst"; : > "$INST"
if [ -s "$BEFORE" ]; then
  join -a2 -e '' -o '0,1.2,2.2' "$BEFORE" "$AFTER" 2>/dev/null | awk '$2 != $3 {print $1, $2, $3}' > "$INST"
fi
printf '{"ok":%s,"rc":%s,"pkg_manager":"%s","installed":[' "$([ "$RC" -eq 0 ] && echo true || echo false)" "$RC" "$PM"
first=1
while read -r n f t; do
  [ -z "$n" ] && continue
  [ $first = 1 ] || printf ','; first=0
  printf '{"name":"%s","from":"%s","to":"%s"}' "$(jesc "$n")" "$(jesc "$f")" "$(jesc "$t")"
done < "$INST"
printf '],"failed":['
first=1
if [ "$MODE" = "selected" ]; then
  while read -r p; do
    [ -z "$p" ] && continue
    grep -q "^$p " "$INST" && continue
    [ $first = 1 ] || printf ','; first=0
    printf '"%s"' "$(jesc "$p")"
  done < "$PKGS"
fi
printf '],"reboot_required":%s,"log":"%s"}\n' "$REBOOT" "$(jesc "$(tail -c 6000 "$LOG")")"
