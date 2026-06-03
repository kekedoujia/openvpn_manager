#!/usr/bin/env bash
# OpenVPN Manager installer. Run as root:  sudo ./deploy/install.sh [./openvpnmgr]
set -euo pipefail

BIN_SRC="${1:-./openvpnmgr}"
BIN_DST="/usr/local/bin/openvpnmgr"
ETC_DIR="/etc/openvpnmgr"
ENV_FILE="$ETC_DIR/openvpnmgr.env"
SHARE_DIR="/usr/local/share/openvpnmgr"
UNIT="/etc/systemd/system/openvpnmgr.service"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJ="$(dirname "$HERE")"

if [[ $EUID -ne 0 ]]; then echo "Please run as root: sudo $0" >&2; exit 1; fi
if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary $BIN_SRC not found. Build first: CGO_ENABLED=0 go build -o openvpnmgr ." >&2
  exit 1
fi

echo "============== OpenVPN Manager installer =============="

# Bind address
echo
echo "Detected interfaces:"
ip -o -4 addr show scope global 2>/dev/null | awk '{print "  "$2"  "$4}'
echo
read -rp "Bind IP for the web panel [10.8.0.1]: " BIND_IP ; BIND_IP=${BIND_IP:-10.8.0.1}
read -rp "Bind port [8080]: " BIND_PORT ; BIND_PORT=${BIND_PORT:-8080}

# Password (preserve existing if present)
EXIST_PW=""
[[ -f "$ENV_FILE" ]] && EXIST_PW=$(grep -E '^ADMIN_PASSWORD=' "$ENV_FILE" | head -1 | cut -d= -f2- || true)
if [[ -n "$EXIST_PW" && "$EXIST_PW" != "change-me-please" ]]; then
  read -rp "Keep existing admin password? [Y/n]: " keep
  if [[ "${keep,,}" == "n" ]]; then read -rsp "New admin password: " ADMIN_PASSWORD; echo; else ADMIN_PASSWORD=$EXIST_PW; fi
else
  read -rsp "Set the web admin password: " ADMIN_PASSWORD ; echo
fi
[[ -z "$ADMIN_PASSWORD" ]] && ADMIN_PASSWORD="change-me-please"

echo "==> Installing binary to $BIN_DST"
install -m 0755 "$BIN_SRC" "$BIN_DST"

echo "==> Installing bundled openvpn-install.sh to $SHARE_DIR"
mkdir -p "$SHARE_DIR"
if [[ -f "$PROJ/openvpn-install.sh" ]]; then
  install -m 0755 "$PROJ/openvpn-install.sh" "$SHARE_DIR/openvpn-install.sh"
fi

echo "==> Writing config to $ENV_FILE"
mkdir -p "$ETC_DIR"
cat > "$ENV_FILE" <<EOF
ADMIN_PASSWORD=${ADMIN_PASSWORD}
LISTEN_ADDR=${BIND_IP}:${BIND_PORT}
OVPN_DIR=/etc/openvpn/server
INSTALL_SH=${SHARE_DIR}/openvpn-install.sh
EOF
chmod 600 "$ENV_FILE"

echo "==> Installing systemd unit"
cp "$HERE/openvpnmgr.service" "$UNIT"
systemctl daemon-reload
systemctl enable openvpnmgr >/dev/null 2>&1 || true

cat <<EOF

Done. Config: $ENV_FILE
  Web panel:  http://${BIND_IP}:${BIND_PORT}/

Start:      sudo systemctl start openvpnmgr
Logs:       journalctl -u openvpnmgr -f
EOF
