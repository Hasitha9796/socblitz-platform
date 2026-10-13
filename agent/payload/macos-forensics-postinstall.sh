#!/bin/sh
# Installs the SocBlitz Forensics endpoint service on macOS. Shipped inside the SocBlitz
# Agent .pkg's Scripts archive and run by the package's postinstall, which
# executes as root with this script's directory as $1's sibling.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST=/Library/Application\ Support/SocBlitz/Forensics
PLIST=/Library/LaunchDaemons/com.socblitz.forensics.plist

mkdir -p "${DEST}"
install -m 0755 "${HERE}/socblitz-forensics" "${DEST}/socblitz-forensics"
install -m 0600 "${HERE}/forensics.config.yaml" "${DEST}/forensics.config.yaml"

cat > "${PLIST}" <<PLISTEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.socblitz.forensics</string>
    <key>ProgramArguments</key>
    <array>
        <string>${DEST}/socblitz-forensics</string>
        <string>--config</string>
        <string>${DEST}/forensics.config.yaml</string>
        <string>client</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>StandardErrorPath</key><string>/var/log/socblitz-forensics.log</string>
</dict>
</plist>
PLISTEOF
chmod 0644 "${PLIST}"

launchctl bootout system "${PLIST}" >/dev/null 2>&1 || true
launchctl bootstrap system "${PLIST}"
exit 0
