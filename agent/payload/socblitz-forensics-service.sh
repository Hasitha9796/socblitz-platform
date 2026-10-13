#!/bin/sh
# Installs / removes the SocBlitz Forensics (Velociraptor) endpoint service on this
# host. Shipped inside the SocBlitz Agent package at /var/ossec/socblitz and called from
# the package's own post-install / pre-remove scripts.
#
# Deliberately POSIX sh and dependency-free: it runs on whatever the endpoint
# has (systemd, SysV, or nothing), during package installation.
set -e

SOCBLITZ_DIR=/var/ossec/socblitz
BIN="${SOCBLITZ_DIR}/socblitz-forensics"
CONF="${SOCBLITZ_DIR}/forensics.config.yaml"
SERVICE=socblitz-forensics
SYSTEMD_UNIT="/etc/systemd/system/${SERVICE}.service"
INITD="/etc/init.d/${SERVICE}"

has_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }

write_systemd_unit() {
    cat > "${SYSTEMD_UNIT}" <<UNIT
[Unit]
Description=SocBlitz Forensics endpoint service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN} --config ${CONF} client
Restart=always
RestartSec=10
LimitNOFILE=20000
KillMode=process

[Install]
WantedBy=multi-user.target
UNIT
}

write_initd() {
    # RHEL keeps init scripts in /etc/rc.d/init.d with /etc/init.d as a
    # symlink that only the chkconfig package provides; make sure the path
    # exists on minimal systems.
    if [ ! -d /etc/init.d ]; then
        if [ -d /etc/rc.d ]; then mkdir -p /etc/rc.d/init.d && ln -s rc.d/init.d /etc/init.d
        else mkdir -p /etc/init.d; fi
    fi
    cat > "${INITD}" <<'INIT'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          socblitz-forensics
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: SocBlitz Forensics endpoint service
### END INIT INFO
BIN=/var/ossec/socblitz/socblitz-forensics
CONF=/var/ossec/socblitz/forensics.config.yaml
PIDFILE=/var/run/socblitz-forensics.pid
case "$1" in
  start)   [ -f "$PIDFILE" ] && kill -0 "$(cat $PIDFILE)" 2>/dev/null && exit 0
           "$BIN" --config "$CONF" client >/dev/null 2>&1 &
           echo $! > "$PIDFILE" ;;
  stop)    [ -f "$PIDFILE" ] && kill "$(cat $PIDFILE)" 2>/dev/null; rm -f "$PIDFILE" ;;
  restart) "$0" stop; "$0" start ;;
  status)  [ -f "$PIDFILE" ] && kill -0 "$(cat $PIDFILE)" 2>/dev/null && echo running || echo stopped ;;
  *)       echo "Usage: $0 {start|stop|restart|status}"; exit 1 ;;
esac
exit 0
INIT
    chmod 0755 "${INITD}"
}

case "${1:-install}" in
install)
    [ -x "${BIN}" ] || { echo "SocBlitz: ${BIN} missing"; exit 1; }
    [ -f "${CONF}" ] || { echo "SocBlitz: ${CONF} missing"; exit 1; }
    if has_systemd; then
        write_systemd_unit
        systemctl daemon-reload
        systemctl enable "${SERVICE}" >/dev/null 2>&1 || true
        systemctl restart "${SERVICE}"
    else
        write_initd
        if command -v update-rc.d >/dev/null 2>&1; then update-rc.d "${SERVICE}" defaults >/dev/null 2>&1 || true
        elif command -v chkconfig >/dev/null 2>&1; then chkconfig --add "${SERVICE}" >/dev/null 2>&1 || true
        fi
        "${INITD}" restart || "${INITD}" start
    fi
    ;;
remove)
    if has_systemd && [ -f "${SYSTEMD_UNIT}" ]; then
        systemctl stop "${SERVICE}" >/dev/null 2>&1 || true
        systemctl disable "${SERVICE}" >/dev/null 2>&1 || true
        rm -f "${SYSTEMD_UNIT}"
        systemctl daemon-reload || true
    elif [ -f "${INITD}" ]; then
        "${INITD}" stop >/dev/null 2>&1 || true
        if command -v update-rc.d >/dev/null 2>&1; then update-rc.d -f "${SERVICE}" remove >/dev/null 2>&1 || true
        elif command -v chkconfig >/dev/null 2>&1; then chkconfig --del "${SERVICE}" >/dev/null 2>&1 || true
        fi
        rm -f "${INITD}"
    fi
    ;;
*) echo "Usage: $0 {install|remove}"; exit 1 ;;
esac
exit 0
