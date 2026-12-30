#!/usr/bin/env bash
# Installs the live shipper as a systemd service on the monitored Ubuntu VM. From then on, new
# auditd records reach the detector from boot onwards, with nothing left open in a terminal.
#
# Usage, from this folder on the VM:
#   sudo bash 05_install_sensor.sh [http://192.168.122.1:3000]   install or reinstall, and start
#   sudo bash 05_install_sensor.sh --uninstall                      stop it and remove it
#   bash 05_install_sensor.sh --check [server]                      test the address and token only
#   bash 05_install_sensor.sh --print [server]                      show the unit, change nothing
#
# The default server is the libvirt host. The ingest token is asked for, never taken as an
# argument, because auditd records every command line.
set -euo pipefail

NAME=lotl-sensor
LIB=/usr/local/lib/$NAME
CONF=/etc/$NAME
UNIT=/etc/systemd/system/$NAME.service
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

fail() { echo "$*" >&2; exit 1; }

mode=install server=''
for arg in "$@"; do
  case $arg in
    --print) mode=print ;;
    --check) mode=check ;;
    --uninstall) mode=uninstall ;;
    -*) fail "Unknown option '$arg'. See the top of this script." ;;
    *) server=$arg ;;
  esac
done
server=${server:-http://192.168.122.1:3000}
[[ $server =~ ^http://([A-Za-z0-9.-]+)(:([0-9]+))?/?$ ]] ||
  fail "Expected an address like http://192.168.122.1:3000, not '$server'."
ADDRESS=${BASH_REMATCH[1]}
PORT=${BASH_REMATCH[3]:-80}

unit() {
  cat <<EOF
[Unit]
Description=LotL detector sensor: sends new auditd records to the detector
After=auditd.service network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=$CONF/sensor.env
ExecStart=/bin/bash $LIB/live_shipper.sh \${LOTL_SERVER}
# Keeps trying while the detector is away. A wrong token shows in: journalctl -u $NAME
Restart=always
RestartSec=15
# It only reads the audit log and opens TCP connections to the detector.
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6

[Install]
WantedBy=multi-user.target
EOF
}

ask_token() {
  if [[ -z ${INGEST_TOKEN:-} ]]; then
    [[ -t 0 ]] || fail "Run this in a terminal, so it can ask for the ingest token."
    read -rsp "Ingest token (INGEST_TOKEN in the detector's .env): " INGEST_TOKEN
    echo
  fi
  [[ -n $INGEST_TOKEN ]] || fail "The token is empty."
  [[ $INGEST_TOKEN =~ ^[A-Za-z0-9._~+/=-]+$ ]] || fail "The token contains characters this script does not expect."
}

# Tests the token without sending any record: the detector answers 401 to a wrong token, and 400
# to a right one when the body holds no audit records. Sets STATUS; empty means no answer.
check_token() {
  STATUS=''
  if { exec 3<>"/dev/tcp/$ADDRESS/$PORT"; } 2>/dev/null; then
    printf 'POST /api/ingest/live?provenance=REAL_AUDITD HTTP/1.1\r\nHost: %s:%s\r\nAuthorization: Bearer %s\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping' \
      "$ADDRESS" "$PORT" "$INGEST_TOKEN" >&3
    IFS=' ' read -r -t 10 -u 3 _ STATUS _ || STATUS=''
    exec 3>&-
  fi
  case $STATUS in
    400) echo "The detector at $server accepted the token." ;;
    401) echo "The detector at $server refused the token. Copy INGEST_TOKEN from its .env again." >&2 ;;
    '') echo "No answer from $server. Is the detector running, and is port $PORT open on the host's libvirt zone?" >&2 ;;
    *) echo "The detector at $server answered $STATUS." >&2 ;;
  esac
}

if [[ $mode == print ]]; then
  unit
  exit 0
fi
if [[ $mode == check ]]; then
  ask_token
  check_token
  [[ $STATUS == 400 ]]
  exit
fi
((EUID == 0)) || fail "Run this with sudo."

if [[ $mode == uninstall ]]; then
  systemctl disable --now "$NAME.service" 2>/dev/null || :
  rm -f "$UNIT"
  rm -rf "$LIB" "$CONF"
  systemctl daemon-reload
  echo "Removed $NAME."
  exit 0
fi

[[ -f $HERE/04_live_shipper.sh ]] || fail "04_live_shipper.sh is missing. Run this from the capture_kit folder."
auditctl -l 2>/dev/null | grep -q execve ||
  fail "auditd is not recording program starts. Load audit.rules first (capture_kit/README.md, section 1)."

ask_token
check_token 2>&1
# A wrong token would only fail again at every restart. An absent detector is fine: the sensor waits.
[[ $STATUS != 401 ]] || exit 1
[[ -n $STATUS ]] || echo "Installing anyway: the sensor keeps trying until the detector answers."

install -d -m 0755 "$LIB"
install -m 0755 "$HERE/04_live_shipper.sh" "$LIB/live_shipper.sh"
install -d -m 0700 "$CONF"
# Builtins only, so the token never appears in a command line.
(umask 077 && printf 'LOTL_SERVER=%s\nINGEST_TOKEN=%s\n' "$server" "$INGEST_TOKEN" >"$CONF/sensor.env")
unit >"$UNIT"
systemctl daemon-reload
systemctl enable "$NAME.service" >/dev/null 2>&1
systemctl restart "$NAME.service"

echo "$NAME is installed and starts at every boot. New audit records go to $server."
echo "  Status:  systemctl status $NAME"
echo "  Log:     journalctl -u $NAME -f"
echo "  Remove:  sudo bash 05_install_sensor.sh --uninstall"
echo "Stop any shipper still running in a terminal, or records arrive twice."
