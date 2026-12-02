#!/usr/bin/env bash
# SWG Source Control - server installer
# Works on Ubuntu, Debian, AlmaLinux / Rocky / RHEL (systemd + python3 3.6+).
#
#   sudo ./install.sh                      install or update (keeps your config and key)
#   sudo ./install.sh --swg-main /path     use this swg-main folder instead of searching
#   sudo ./install.sh --port 8790          service port (default 8790)
#   sudo ./install.sh --new-key            make a new owner key and 2FA secret
#   sudo ./install.sh --open-firewall      also open the port in firewalld / ufw
#   sudo ./install.sh --uninstall          remove the service (keeps backups and audit log)
#
# License: MIT
set -euo pipefail

APP=swgsource-control
OPT=/opt/$APP
ETC=/etc/$APP
STATE=/var/lib/$APP
UNIT=/etc/systemd/system/$APP.service
HERE="$(cd "$(dirname "$0")" && pwd)"

SWG_MAIN=""; PORT=8790; NEW_KEY=0; OPEN_FW=0; UNINSTALL=0
while [ $# -gt 0 ]; do
  case "$1" in
    --swg-main) SWG_MAIN="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --new-key) NEW_KEY=1; shift ;;
    --open-firewall) OPEN_FW=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

say()  { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
die()  { printf '\n\033[1;31mERROR: %s\033[0m\n' "$*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run this with sudo (as root)."
command -v systemctl >/dev/null || die "systemd is required."

if [ "$UNINSTALL" = 1 ]; then
  say "Removing $APP"
  systemctl disable --now $APP 2>/dev/null || true
  rm -f "$UNIT"; systemctl daemon-reload
  rm -rf "$OPT"
  echo "Removed the service and program files."
  echo "Kept: $ETC (config, key hash, certificate) and $STATE (backups, audit log). Delete them by hand if you want."
  exit 0
fi

# ---------------------------------------------------------------- python
say "Checking requirements"
PY=$(command -v python3 || true)
if [ -z "$PY" ]; then
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq python3 openssl
  elif command -v dnf >/dev/null; then dnf install -y -q python3 openssl
  elif command -v yum >/dev/null; then yum install -y -q python3 openssl
  else die "Install python3 (3.6 or newer) and run this again."; fi
  PY=$(command -v python3)
fi
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' || die "python3 is older than 3.6."
command -v openssl >/dev/null || die "openssl is required (apt install openssl / dnf install openssl)."
echo "python3: $("$PY" -V 2>&1)"

# ---------------------------------------------------------------- swg-main
say "Finding swg-main"
if [ -z "$SWG_MAIN" ] && [ -f "$ETC/config.ini" ]; then
  SWG_MAIN=$(sed -n 's/^swg_main *= *//p' "$ETC/config.ini" | head -1)
fi
if [ -z "$SWG_MAIN" ]; then
  for d in /home/*/swg-main /opt/swg-main /srv/swg-main /root/swg-main; do
    if [ -d "$d/exe/linux" ]; then SWG_MAIN="$d"; break; fi
  done
fi
[ -n "$SWG_MAIN" ] || die "Could not find swg-main. Run again with --swg-main /path/to/swg-main"
[ -d "$SWG_MAIN/exe/linux" ] || die "$SWG_MAIN/exe/linux does not exist - is that an SWG Source swg-main folder?"
SWG_MAIN="$(cd "$SWG_MAIN" && pwd)"
SVC_USER=$(stat -c %U "$SWG_MAIN")
SVC_GROUP=$(stat -c %G "$SWG_MAIN")
[ "$SVC_USER" != "root" ] || echo "WARNING: swg-main is owned by root, so the service will run as root."
echo "swg-main:      $SWG_MAIN"
echo "service user:  $SVC_USER"

[ -x "$SWG_MAIN/startServer.sh" ] && echo "found startServer.sh" || echo "WARNING: $SWG_MAIN/startServer.sh not found - set your own start command in $ETC/config.ini"
if sudo -u "$SVC_USER" bash -lc 'command -v ant' >/dev/null 2>&1; then echo "found ant (used by startServer.sh and for stop)"
else echo "WARNING: 'ant' is not on $SVC_USER's PATH - start/stop will fail until it is (or change the commands in $ETC/config.ini)"; fi
command -v killall >/dev/null || echo "WARNING: 'killall' is missing (ant stop needs it): apt install psmisc / dnf install psmisc"

for f in localOptions.cfg rare_loot.cfg space_gcw.cfg space_rare_loot.cfg; do
  p="$SWG_MAIN/exe/linux/$f"
  if [ -f "$p" ]; then
    if sudo -u "$SVC_USER" test -w "$p"; then echo "found $f (writable)"; else echo "found $f - NOT writable by $SVC_USER, settings in it can't be saved"; fi
  fi
done

# ---------------------------------------------------------------- files
say "Installing program files to $OPT"
install -d -m 755 "$OPT"
install -m 755 "$HERE/swgctl_server.py" "$OPT/swgctl_server.py"
if [ -f "$OPT/settings_catalog.json" ] && ! cmp -s "$HERE/settings_catalog.json" "$OPT/settings_catalog.json"; then
  cp -p "$OPT/settings_catalog.json" "$OPT/settings_catalog.json.$(date +%Y%m%d_%H%M%S).bak"
  echo "Your previous settings_catalog.json was backed up next to the new one."
fi
install -m 644 "$HERE/settings_catalog.json" "$OPT/settings_catalog.json"
install -d -m 750 -o "$SVC_USER" -g "$SVC_GROUP" "$STATE" "$STATE/backups" "$STATE/actions"
install -d -m 750 -o root -g "$SVC_GROUP" "$ETC" "$ETC/tls"

# ---------------------------------------------------------------- certificate
if [ ! -f "$ETC/tls/cert.pem" ]; then
  say "Creating the HTTPS certificate"
  HOST=$(hostname -f 2>/dev/null || hostname)
  SAN="DNS:$HOST,DNS:localhost,IP:127.0.0.1"
  for ip in $(hostname -I 2>/dev/null); do SAN="$SAN,IP:$ip"; done
  CNF=$(mktemp)
  printf '[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=%s\n[ext]\nsubjectAltName=%s\n' "$HOST" "$SAN" > "$CNF"
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -keyout "$ETC/tls/key.pem" -out "$ETC/tls/cert.pem" -config "$CNF" 2>/dev/null
  rm -f "$CNF"
fi
chown root:"$SVC_GROUP" "$ETC/tls/key.pem" "$ETC/tls/cert.pem"
chmod 640 "$ETC/tls/key.pem"; chmod 644 "$ETC/tls/cert.pem"
FPR=$(openssl x509 -in "$ETC/tls/cert.pem" -noout -fingerprint -sha256 | cut -d= -f2)

# ---------------------------------------------------------------- config
NEW_CONFIG=0
if [ ! -f "$ETC/config.ini" ]; then
  NEW_CONFIG=1
  say "Writing $ETC/config.ini"
  LOGS=""
  for f in $(ls -1 "$SWG_MAIN"/exe/linux/logs/*.log 2>/dev/null | head -10); do
    LOGS="$LOGS$(basename "$f" .log) = $f"$'\n'
  done
  "$PY" - "$HERE/config.example.ini" "$ETC/config.ini" "$SWG_MAIN" "$PORT" "$(hostname)" "$LOGS" <<'PYEOF'
import re, sys
src, dst, swg, port, host, logs = sys.argv[1:7]
t = open(src).read()
def put(key, val):
    global t
    t = re.sub(r"(?m)^%s *=.*$" % re.escape(key), lambda m: "%s = %s" % (key, val), t, count=1)
put("swg_main", swg); put("port", port); put("server_name", host)
t = t.replace("server_output = ${server:swg_main}/output.log\n", "server_output = ${server:swg_main}/output.log\n" + logs)
open(dst, "w").write(t)
PYEOF
fi
chown root:"$SVC_GROUP" "$ETC/config.ini"; chmod 640 "$ETC/config.ini"

# ---------------------------------------------------------------- key + 2FA
CURRENT_HASH=$(sed -n 's/^owner_key_sha256 *= *//p' "$ETC/config.ini" | head -1)
SHOW_KEY=""
if [ -z "$CURRENT_HASH" ] || [ "$NEW_KEY" = 1 ]; then
  say "Creating the owner key and 2FA secret"
  read -r KEY HASH TOTP <<<"$("$PY" -c '
import secrets, hashlib, base64
k = secrets.token_urlsafe(24)
print(k, hashlib.sha256(k.encode()).hexdigest(), base64.b32encode(secrets.token_bytes(20)).decode())')"
  sed -i "s/^owner_key_sha256 *=.*/owner_key_sha256 = $HASH/; s/^totp_secret *=.*/totp_secret = $TOTP/" "$ETC/config.ini"
  SHOW_KEY="$KEY"; SHOW_TOTP="$TOTP"
fi

# ---------------------------------------------------------------- systemd
say "Installing the systemd service"
cat > "$UNIT" <<EOF
[Unit]
Description=SWG Source Control service
After=network-online.target
Wants=network-online.target

[Service]
User=$SVC_USER
Group=$SVC_GROUP
Environment=SWGCTL_CONFIG=$ETC/config.ini
ExecStart=$PY $OPT/swgctl_server.py
Restart=on-failure
RestartSec=5
KillMode=process
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
# KillMode=process: restarting this service never kills a game server it started.
# No PrivateTmp/ProtectSystem: the game server is started from this service and must see the normal filesystem.
systemctl daemon-reload
systemctl enable $APP >/dev/null 2>&1
systemctl restart $APP
sleep 2
systemctl is-active --quiet $APP || { journalctl -u $APP -n 30 --no-pager; die "The service did not start (log above)."; }

if curl -sk --max-time 5 "https://127.0.0.1:$PORT/api/info" | grep -q '"success": true'; then
  echo "Self-test: OK (https://127.0.0.1:$PORT/api/info answers)"
else
  echo "Self-test: the service is running but did not answer on port $PORT - check: journalctl -u $APP"
fi

# ---------------------------------------------------------------- firewall
if [ "$OPEN_FW" = 1 ]; then
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$PORT/tcp" >/dev/null && firewall-cmd --reload >/dev/null && echo "firewalld: opened $PORT/tcp"
  elif command -v ufw >/dev/null && ufw status | grep -q active; then
    ufw allow "$PORT/tcp" >/dev/null && echo "ufw: opened $PORT/tcp"
  else
    echo "No active firewalld or ufw found - nothing to open."
  fi
fi

# ---------------------------------------------------------------- summary
say "Done"
IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo "Server address for the app:  https://${IP:-<this server>}:$PORT"
echo "Certificate fingerprint:     $FPR"
echo "  (the app shows this the first time it connects - check that they match)"
if [ -n "$SHOW_KEY" ]; then
  echo
  echo "OWNER KEY (shown once - save it in a password manager):"
  echo "    $SHOW_KEY"
  echo
  echo "2FA (needed when you connect from outside your trusted networks):"
  echo "    secret: $SHOW_TOTP"
  echo "    add it to an authenticator app (Google Authenticator, Authy, Aegis, ...) as:"
  echo "    otpauth://totp/SWGSourceControl:$(hostname)?secret=$SHOW_TOTP&issuer=SWGSourceControl"
else
  echo "Owner key and 2FA secret were kept (use --new-key to replace them)."
fi
echo
echo "Config: $ETC/config.ini   (edit, then: sudo systemctl restart $APP)"
echo "Audit log and backups: $STATE"
[ "$OPEN_FW" = 1 ] || echo "If the app cannot connect, open port $PORT/tcp in your firewall (or re-run with --open-firewall)."
