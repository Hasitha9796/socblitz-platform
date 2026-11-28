#!/usr/bin/env bash
#
# Publishes the built SocBlitz Agent packages so the dashboard's
# "SocBlitz Agents > Deploy new agent" tab can list and serve them.
#
#   sudo ./publish-packages.sh [--base-url https://siem.example.com/socblitz-agents]
#
# It copies ./dist to /var/www/socblitz-agents, adds an nginx location that serves
# that directory over the dashboard's own TLS listener, and points the plugin
# at both through /etc/wazuh-dashboard/opensearch_dashboards.yml. Re-running is
# safe; everything it writes lives between SocBlitz markers.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "${HERE}/socblitz-agent.env"
DIST="${HERE}/dist"
WWW="${SOCBLITZ_AGENT_WWW:-/var/www/socblitz-agents}"
CONF="/etc/wazuh-dashboard/opensearch_dashboards.yml"
NGINX_SITE="/etc/nginx/sites-available/socblitz-dashboard"
MARK_BEGIN="# >>> SocBlitz agent packages (managed) >>>"
MARK_END="# <<< SocBlitz agent packages <<<"

log()  { echo "[socblitz-agent-publish] $*"; }
warn() { echo "[socblitz-agent-publish] WARNING: $*" >&2; }
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo)." >&2; exit 1; }
[[ -d "${DIST}" ]] || { echo "${DIST} not found — run ./build-socblitz-agents.sh first." >&2; exit 1; }

BASE_URL=""
[[ "${1:-}" == "--base-url" ]] && BASE_URL="${2:-}"
if [[ -z "${BASE_URL}" ]]; then
  host="$(hostname -I 2>/dev/null | awk '{print $1}')"
  BASE_URL="https://${host}/socblitz-agents"
fi

log "Publishing $(ls "${DIST}" | wc -l) file(s) to ${WWW}"
mkdir -p "${WWW}"
cp -f "${DIST}"/* "${WWW}/"
# Drop what the build superseded, or the Deploy tab keeps offering it.
for f in "${WWW}"/*; do
  [[ -e "${DIST}/$(basename "${f}")" ]] || { log "removing superseded $(basename "${f}")"; rm -f "${f}"; }
done
chmod 0644 "${WWW}"/*
# nginx serves these; the dashboard only reads the directory listing.
chown -R root:root "${WWW}"

# ---- nginx: serve the directory next to the dashboard ----------------------
if [[ -f "${NGINX_SITE}" ]]; then
  if ! grep -q "${MARK_BEGIN}" "${NGINX_SITE}"; then
    # Insert just before the catch-all proxy location so it wins the match.
    python3 - "${NGINX_SITE}" "${WWW}" "${MARK_BEGIN}" "${MARK_END}" <<'PY'
import sys
site, www, begin, end = sys.argv[1:5]
block = f"""    {begin}
    # Agent packages for the SocBlitz Agents > Deploy tab. Static files only, no
    # proxying, so they survive every wazuh-dashboard upgrade untouched.
    location /socblitz-agents/ {{
        alias {www}/;
        autoindex on;
        add_header Cache-Control "public, max-age=300";
    }}
    {end}

"""
text = open(site).read()
anchor = "    location / {"
if anchor in text and begin not in text:
    text = text.replace(anchor, block + anchor, 1)
    open(site, 'w').write(text)
    print("inserted")
else:
    print("skipped")
PY
  else
    log "nginx location already present."
  fi
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx && log "nginx reloaded."
  else
    warn "nginx -t failed; the location block was NOT activated. Check ${NGINX_SITE}."
  fi
else
  warn "${NGINX_SITE} not found — skipped the download location. Serve ${WWW} yourself and pass --base-url."
fi

# ---- dashboard config ------------------------------------------------------
MANAGER="${SOCBLITZ_MANAGER_ADDRESS:-$(hostname -I 2>/dev/null | awk '{print $1}')}"
python3 - "${CONF}" "${WWW}" "${BASE_URL}" "${MANAGER}" <<'PY'
import re, sys
conf, www, base, manager = sys.argv[1:5]
begin = "# >>> SocBlitz agent packages (managed) >>>"
end   = "# <<< SocBlitz agent packages <<<"
text = open(conf).read()
# Other settings can share this block (socblitz_agents.scheduler); only ours are replaced.
ours = ("socblitz_agents.packagesPath:", "socblitz_agents.downloadBase:", "socblitz_agents.managerAddress:")
old = re.search(re.escape(begin) + r"\n(.*?)" + re.escape(end), text, flags=re.S)
kept = [l for l in old.group(1).splitlines() if l.strip() and not l.startswith(ours)] if old else []
block = "\n".join([begin,
                   f"socblitz_agents.packagesPath: {www}",
                   f"socblitz_agents.downloadBase: {base}",
                   f"socblitz_agents.managerAddress: {manager}",
                   *kept,
                   end, ""])
if begin in text:
    text = re.sub(re.escape(begin) + r".*?" + re.escape(end) + r"\n?", block, text, flags=re.S)
else:
    text = text.rstrip("\n") + "\n\n" + block
open(conf, "w").write(text)
print("configured")
PY
log "Dashboard config updated (packagesPath=${WWW}, downloadBase=${BASE_URL}, manager=${MANAGER})"
systemctl restart wazuh-dashboard 2>/dev/null || warn "restart wazuh-dashboard yourself."
log "Done — open SocBlitz Agents > Deploy new agent."
