#!/bin/sh
# SocBlitz patch management: reboot the endpoint after a short delay so the
# collection can report back first. Args file (argv[1], JSON): {"delay_seconds": 60}
D="$(sed -n 's/.*"delay_seconds"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' "${1:-/dev/null}" 2>/dev/null | head -1)"; [ -z "$D" ] && D=60
if [ "$(uname -s)" = "Darwin" ]; then
  (sleep "$D"; shutdown -r now "SocBlitz patch management reboot") >/dev/null 2>&1 &
elif command -v systemd-run >/dev/null 2>&1; then
  systemd-run --on-active="${D}s" --unit=socblitz-patch-reboot systemctl reboot >/dev/null 2>&1 || (sleep "$D"; reboot) >/dev/null 2>&1 &
else
  (sleep "$D"; reboot) >/dev/null 2>&1 &
fi
printf '{"ok":true,"scheduled_in_seconds":%s}\n' "$D"
