#!/usr/bin/env bash
# Runs the detector as a systemd user service on the host. It starts at boot and restarts after a
# crash. The dashboard listens on 127.0.0.1 only. On the libvirt bridge it serves the ingest route
# alone, so the VM's sensor can send events but cannot read alerts or change settings, and the
# local network reaches neither.
#
# Usage, as your own user (not sudo):
#   bash deploy/install_detector_service.sh              install or reinstall, and start
#   bash deploy/install_detector_service.sh --uninstall  stop it and remove it
#   bash deploy/install_detector_service.sh --print      show the unit, change nothing
#
# LOTL_ADDRESS sets the address sensors use (default: the IPv4 address of virbr0), LOTL_PORT the
# port for both (default 3000).
set -euo pipefail

NAME=lotl-detector
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
UNIT_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
UNIT=$UNIT_DIR/$NAME.service
ENV_FILE=$REPO/.env

fail() { echo "$*" >&2; exit 1; }

mode=install
case ${1:-} in
  '') ;;
  --print) mode=print ;;
  --uninstall) mode=uninstall ;;
  *) fail "Unknown option '$1'. See the top of this script." ;;
esac
((EUID != 0)) || fail "Run this as your own user, not with sudo: it installs a user service."

if [[ $mode == uninstall ]]; then
  systemctl --user disable --now "$NAME.service" 2>/dev/null || :
  rm -f "$UNIT"
  systemctl --user daemon-reload
  echo "Removed $NAME. The token in .env is kept."
  exit 0
fi

NODE=$(command -v node) || fail "Node.js is not on PATH. Install Node 22 or newer."
"$NODE" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)' ||
  fail "Node 22 or newer is needed; $NODE is older."
ADDRESS=${LOTL_ADDRESS:-$(ip -4 -o addr show dev virbr0 2>/dev/null | awk '{ split($4, a, "/"); print a[1]; exit }')}
[[ -n $ADDRESS ]] || fail "No libvirt bridge (virbr0) found. Start libvirt's default network, or set LOTL_ADDRESS."
PORT=${LOTL_PORT:-3000}
[[ $ADDRESS != 0.0.0.0 && $ADDRESS != 127.* ]] ||
  fail "Give the address the VM reaches the host on, not $ADDRESS. Fedora's default firewall zone opens high ports to the local network."

unit() {
  cat <<EOF
[Unit]
Description=LotL detector: scores live auditd events and writes SIEM alerts
# Until libvirt brings up $ADDRESS the server cannot listen, so it keeps retrying.
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=$REPO
# These win over .env, which keeps the token and the Gemini key. The dashboard has no login, so
# it stays on this machine; the bridge address serves the ingest route and nothing else.
Environment=HOST=127.0.0.1
Environment=INGEST_HOST=$ADDRESS
Environment=PORT=$PORT
Environment=CONSOLE_URL=http://127.0.0.1:$PORT
ExecStart=$NODE dist/server.mjs --production
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF
}

if [[ $mode == print ]]; then
  unit
  exit 0
fi

[[ -f $REPO/dist/server.mjs ]] || fail "No build yet. Run: cd \"$REPO\" && npm run build"
[[ -f $REPO/models/real_auditd_bundle.json ]] || fail "No trained model. Run: npm run cli:train"

# The sensor must prove itself with a token. Make one if .env has none, without printing it.
[[ -f $ENV_FILE ]] || cp "$REPO/.env.example" "$ENV_FILE"
chmod 600 "$ENV_FILE"
if ! grep -qE '^INGEST_TOKEN=.+' "$ENV_FILE"; then
  token=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
  tmp=$(mktemp "$ENV_FILE.XXXXXX")
  found=''
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line == INGEST_TOKEN=* ]]; then line=INGEST_TOKEN=$token found=yes; fi
    printf '%s\n' "$line"
  done <"$ENV_FILE" >"$tmp"
  [[ -n $found ]] || printf 'INGEST_TOKEN=%s\n' "$token" >>"$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$ENV_FILE"
  echo "Wrote a new ingest token to .env."
fi

mkdir -p "$UNIT_DIR"
unit >"$UNIT"
systemctl --user daemon-reload
systemctl --user enable "$NAME.service" >/dev/null 2>&1
systemctl --user restart "$NAME.service"

# A user service stops at logout unless lingering is on.
if [[ $(loginctl show-user "$USER" -p Linger --value 2>/dev/null) != yes ]]; then
  if loginctl enable-linger "$USER" 2>/dev/null; then
    echo "Turned on lingering, so $NAME starts at boot, before anyone logs in."
  else
    echo "$NAME starts when you log in. To start it at boot instead: sudo loginctl enable-linger $USER"
  fi
fi

up=''
for _ in {1..40}; do
  if { exec 3<>"/dev/tcp/$ADDRESS/$PORT"; } 2>/dev/null; then
    exec 3>&-
    up=yes
    break
  fi
  sleep 0.25
done
if [[ -n $up ]]; then
  echo "$NAME is running."
  echo "  Dashboard, this machine only:  http://127.0.0.1:$PORT"
  echo "  Sensors send to:               http://$ADDRESS:$PORT"
else
  echo "$NAME has not answered on $ADDRESS:$PORT yet. See: journalctl --user -u $NAME -n 30"
fi

zone=$(firewall-cmd --get-zone-of-interface=virbr0 2>/dev/null || :)
if [[ -n $zone ]] && ! firewall-cmd --zone="$zone" --query-port="$PORT/tcp" >/dev/null 2>&1; then
  echo "The firewall still stops the VM reaching port $PORT. Open it on the libvirt bridge only:"
  echo "  sudo firewall-cmd --zone=$zone --add-port=$PORT/tcp --permanent && sudo firewall-cmd --reload"
fi

echo "  Status:   systemctl --user status $NAME"
echo "  Log:      journalctl --user -u $NAME -f"
echo "  Rebuild:  npm run build && systemctl --user restart $NAME"
echo "  Token for the VM's sensor:  grep '^INGEST_TOKEN=' .env"
