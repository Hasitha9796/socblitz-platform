#!/bin/sh
# SocBlitz patch scan (Linux / macOS). Prints ONE JSON document on stdout:
#   { os, distro, kernel, pkg_manager, reboot_required, reboot_reason,
#     last_boot, uptime_seconds, updates:[{name,current,candidate,security,source,arch,title}], errors:[] }
# Args file (argv[1], JSON): {"refresh": true|false}  - refresh the package index first.
# Runs as root under the SocBlitz Forensics (Velociraptor) client. POSIX sh so it
# works on Debian (dash), RHEL, SUSE, Alpine and macOS alike.
set -u
ARGS="${1:-}"
REFRESH=1
if [ -n "$ARGS" ] && [ -f "$ARGS" ] && grep -q '"refresh"[[:space:]]*:[[:space:]]*false' "$ARGS"; then REFRESH=0; fi

TMP="${TMPDIR:-/tmp}/socblitz-patch-scan.$$"
mkdir -p "$TMP"; trap 'rm -rf "$TMP"' EXIT
ERRS="$TMP/errors"; : > "$ERRS"
UPD="$TMP/updates"; : > "$UPD"
err() { printf '%s\n' "$1" >> "$ERRS"; }

# JSON string escaping (backslash, quote, control chars)
jesc() { printf '%s' "$1" | tr -d '\000-\010\013\014\016-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" -e "s/$(printf '\r')/\\\\r/g" | tr '\n' '\001' | sed "s/$(printf '\001')/\\\\n/g"; }
# emit name current candidate security source arch [title]
emit() { printf '{"name":"%s","current":"%s","candidate":"%s","security":%s,"source":"%s","arch":"%s","title":"%s"}\n' \
  "$(jesc "$1")" "$(jesc "$2")" "$(jesc "$3")" "$4" "$(jesc "$5")" "$(jesc "$6")" "$(jesc "${7:-}")" >> "$UPD"; }

OS="linux"; DISTRO=""; KERNEL="$(uname -r 2>/dev/null)"; PM=""
REBOOT=false; REBOOT_REASON=""
case "$(uname -s 2>/dev/null)" in Darwin) OS="darwin";; esac

if [ "$OS" = "darwin" ]; then
  DISTRO="macOS $(sw_vers -productVersion 2>/dev/null)"
  PM="softwareupdate"
  OUT="$TMP/su"
  if softwareupdate -l > "$OUT" 2>&1; then :; fi
  # Format (12+): "* Label: macOS Sonoma 14.5-23F79" then "Title: ..., Version: ..., Size: ...KiB, Recommended: YES, Action: restart,"
  LABEL=""
  while IFS= read -r line; do
    case "$line" in
      *"* Label: "*) LABEL="${line#*\* Label: }";;
      *"Title: "*)
        T="${line#*Title: }"; T="${T%%,*}"
        V="$(printf '%s' "$line" | sed -n 's/.*Version: \([^,]*\),.*/\1/p')"
        SEC=false; case "$line" in *"Recommended: YES"*) SEC=true;; esac
        [ -n "$LABEL" ] && emit "$LABEL" "" "$V" "$SEC" "softwareupdate" "$(uname -m)" "$T"
        LABEL="";;
    esac
  done < "$OUT"
  grep -qi 'No new software available' "$OUT" || [ -s "$UPD" ] || err "softwareupdate: $(head -c 300 "$OUT" | tr '\n' ' ')"
  LB="$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9]*\).*/\1/p')"
  UP=0; [ -n "$LB" ] && UP=$(( $(date +%s) - LB ))
  LAST_BOOT="$( [ -n "$LB" ] && date -u -r "$LB" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null )"
  grep -q 'Action: restart' "$OUT" 2>/dev/null && { REBOOT=false; } # restart happens after install, not pending
else
  if [ -r /etc/os-release ]; then DISTRO="$(. /etc/os-release; printf '%s' "${PRETTY_NAME:-$NAME $VERSION_ID}")"; fi
  UP="$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)"
  LAST_BOOT="$(date -u -d "@$(( $(date +%s) - UP ))" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || true)"
  export DEBIAN_FRONTEND=noninteractive LC_ALL=C LANG=C

  if command -v apt-get >/dev/null 2>&1; then
    PM="apt"
    if [ "$REFRESH" = 1 ]; then apt-get -qq update > "$TMP/aptupd" 2>&1 || err "apt-get update: $(tail -c 400 "$TMP/aptupd" | tr '\n' ' ')"; fi
    # Simulated dist-upgrade: "Inst pkg [cur] (cand Origin:Suite/archive, ... [arch])" - new deps have no [cur].
    apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>"$TMP/apterr" | grep '^Inst ' > "$TMP/inst" || true
    [ -s "$TMP/apterr" ] && err "apt-get: $(tail -c 300 "$TMP/apterr" | tr '\n' ' ')"
    while IFS= read -r line; do
      # drop the trailing "[deps ]" / "[]" that apt appends on some lines
      line="$(printf '%s' "$line" | sed 's/) \[[^]]*\]$/)/')"
      rest="${line#Inst }"; name="${rest%% *}"; rest="${rest#* }"
      cur=""; case "$rest" in "["*) cur="${rest#[}"; cur="${cur%%]*}"; rest="${rest#*] }";; esac
      inside="${rest#(}"; inside="${inside%)*}"
      cand="${inside%% *}"; origins="${inside#* }"
      arch="$(printf '%s' "$line" | sed -n 's/.*\[\([a-z0-9]*\)\])$/\1/p')"
      src="$(printf '%s' "$origins" | sed 's/ \[[a-z0-9]*\]$//' | tr -d ')' | cut -d, -f1 | sed 's/^[^:]*://')"
      sec=false; case "$origins" in *-security*|*Debian-Security*|*/security*) sec=true;; esac
      emit "$name" "$cur" "$cand" "$sec" "$src" "$arch"
    done < "$TMP/inst"
    if [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; then
      REBOOT=true
      REBOOT_REASON="$(cat /var/run/reboot-required.pkgs /run/reboot-required.pkgs 2>/dev/null | sort -u | tr '\n' ' ')"
    fi

  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    if command -v dnf >/dev/null 2>&1; then PM="dnf"; else PM="yum"; fi
    [ "$REFRESH" = 1 ] && "$PM" -q makecache > /dev/null 2>"$TMP/mc" || true
    # check-update exits 100 when updates exist. "name.arch  version  repo"
    "$PM" -q check-update 2>"$TMP/cuerr" | awk 'NF==3 && $1 ~ /\./ {print $1, $2, $3}' > "$TMP/cu"
    rc=$?; [ -s "$TMP/cuerr" ] && grep -vqi 'metadata\|warning' "$TMP/cuerr" && err "$PM check-update: $(tail -c 300 "$TMP/cuerr" | tr '\n' ' ')"
    "$PM" -q check-update --security 2>/dev/null | awk 'NF==3 && $1 ~ /\./ {print $1}' | sort -u > "$TMP/sec" || true
    while read -r na ver repo; do
      [ -z "$na" ] && continue
      name="${na%.*}"; arch="${na##*.}"
      cur="$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$name" 2>/dev/null | head -1)"; case "$cur" in *"not installed"*) cur="";; esac
      sec=false; grep -qx "$na" "$TMP/sec" && sec=true
      emit "$name" "$cur" "$ver" "$sec" "$repo" "$arch"
    done < "$TMP/cu"
    if command -v needs-restarting >/dev/null 2>&1; then
      needs-restarting -r >/dev/null 2>&1 || { REBOOT=true; REBOOT_REASON="needs-restarting: core libraries or kernel updated"; }
    else
      newest="$(rpm -q kernel --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>/dev/null | sort -V | tail -1)"
      [ -n "$newest" ] && [ "$newest" != "$KERNEL" ] && { REBOOT=true; REBOOT_REASON="kernel $newest installed, running $KERNEL"; }
    fi

  elif command -v zypper >/dev/null 2>&1; then
    PM="zypper"
    [ "$REFRESH" = 1 ] && zypper -n -q refresh > /dev/null 2>"$TMP/zr" || true
    # "S | Repository | Name | Current Version | Available Version | Arch"
    zypper -n -q --no-refresh lu 2>"$TMP/zerr" | awk -F'|' 'NF>=6 && $1 !~ /^S/ && $1 !~ /^-/ {gsub(/^ +| +$/,"",$2);gsub(/^ +| +$/,"",$3);gsub(/^ +| +$/,"",$4);gsub(/^ +| +$/,"",$5);gsub(/^ +| +$/,"",$6); print $3"\t"$4"\t"$5"\t"$2"\t"$6}' > "$TMP/zu"
    zypper -n -q --no-refresh lp --category security 2>/dev/null | awk -F'|' 'NF>=3 {gsub(/^ +| +$/,"",$2); print $2}' > "$TMP/zsec" || true
    while IFS="$(printf '\t')" read -r name cur cand repo arch; do
      [ -z "$name" ] && continue
      sec=false; [ -s "$TMP/zsec" ] && sec=true   # security patches pending => flag all (zypper patches are not per package)
      emit "$name" "$cur" "$cand" "$sec" "$repo" "$arch"
    done < "$TMP/zu"
    zypper -n -q needs-rebooting >/dev/null 2>&1; [ $? -eq 102 ] && { REBOOT=true; REBOOT_REASON="zypper needs-rebooting"; }

  elif command -v apk >/dev/null 2>&1; then
    PM="apk"
    [ "$REFRESH" = 1 ] && apk update > /dev/null 2>&1 || true
    # "pkg-1.2.3-r0 < 1.2.4-r0"
    apk version -l '<' 2>/dev/null | awk '$2=="<" {print $1, $3}' | while read -r pv cand; do
      name="$(printf '%s' "$pv" | sed 's/-[0-9][^-]*-r[0-9]*$//')"; cur="${pv#$name-}"
      emit "$name" "$cur" "$cand" false "apk" "$(uname -m)"
    done
    newest="$(ls /lib/modules 2>/dev/null | sort -V | tail -1)"; [ -n "$newest" ] && [ "$newest" != "$KERNEL" ] && REBOOT=true
  else
    err "no supported package manager found (apt, dnf/yum, zypper, apk)"
  fi
fi

printf '{"os":"%s","distro":"%s","kernel":"%s","pkg_manager":"%s","reboot_required":%s,"reboot_reason":"%s","last_boot":"%s","uptime_seconds":%s,"updates":[' \
  "$OS" "$(jesc "$DISTRO")" "$(jesc "$KERNEL")" "$PM" "$REBOOT" "$(jesc "$REBOOT_REASON")" "$LAST_BOOT" "${UP:-0}"
paste -sd, "$UPD" | tr -d '\n'
printf '],"errors":['
sed 's/\\/\\\\/g; s/"/\\"/g; s/^/"/; s/$/"/' "$ERRS" | paste -sd, | tr -d '\n'
printf ']}\n'
