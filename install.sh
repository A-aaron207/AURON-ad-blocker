#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo bash install.sh"
  exit 1
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_USER="${SUDO_USER:-pi}"

echo "[1/5] Installing dnsmasq, Python Flask, Requests & curl..."
apt-get update
apt-get install -y dnsmasq python3-flask python3-requests curl

echo "[2/5] Freeing port 53 (disabling systemd-resolved if active)..."
systemctl disable --now systemd-resolved 2>/dev/null || true

echo "[3/5] Downloading initial blocklists & configuring dnsmasq..."
mkdir -p /etc/pi-adblock "$APP_DIR/data"
chown -R "$APP_USER:$APP_USER" "$APP_DIR/data"
python3 -c "import sys; sys.path.insert(0, '$APP_DIR'); import adblock; print(adblock.update_blocklists())"

echo "[4/5] Installing pi-adblock systemd service (port 8080)..."
cat > /etc/systemd/system/pi-adblock.service << EOF
[Unit]
Description=Pi-AdBlock Web Dashboard
After=network-online.target dnsmasq.service

[Service]
Type=simple
User=root
WorkingDirectory=$APP_DIR
ExecStart=/usr/bin/python3 $APP_DIR/app.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now pi-adblock.service

echo "[5/5] Adding weekly blocklist auto-update cron..."
(crontab -l 2>/dev/null | grep -v "pi-adblock"; echo "0 4 * * 0 /usr/bin/python3 -c \"import sys; sys.path.insert(0, '$APP_DIR'); import adblock; adblock.update_blocklists()\" >/dev/null 2>&1") | crontab -

LAN_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "Pi-AdBlock installed and running!"
echo "  Web Dashboard: http://${LAN_IP}:8080"
echo "  Set Router/Device DNS to: ${LAN_IP}"
