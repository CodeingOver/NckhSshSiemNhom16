#!/usr/bin/env bash
# Playbook 1 (Active Response): Chặn IP nguồn tấn công từ cảnh báo JSON Cowrie/SSHD
# Cài đặt tại: /var/ossec/active-response/bin/cowrie-firewall-drop.sh (chmod 750, chown root:wazuh)
# Đã kiểm chứng thực tế trên vm-cowrie-target ngày 11/12/2026.

set -euo pipefail

LOG_FILE="/var/ossec/logs/active-responses.log"
read -r INPUT_JSON || exit 0

PARSED="$(python3 - "$INPUT_JSON" << 'PYEOF'
import json, ipaddress, sys

try:
    msg = json.loads(sys.argv[1])
except Exception:
    sys.exit(0)

cmd = msg.get("command", "")
alert = msg.get("parameters", {}).get("alert", {})
data = alert.get("data", {})
src_ip = data.get("src_ip") or data.get("srcip") or ""

try:
    ip_obj = ipaddress.IPv4Address(src_ip)
except Exception:
    sys.exit(0)

# Miễn trừ dải nội bộ, loopback và link-local
if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
    sys.exit(0)

print(f"{cmd}|{src_ip}")
PYEOF
)"

[ -z "$PARSED" ] && exit 0
ACTION="${PARSED%%|*}"
SRC_IP="${PARSED##*|}"
TS="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"

if [ "$ACTION" = "add" ]; then
    if ! iptables -C INPUT -s "$SRC_IP" -j DROP 2>/dev/null; then
        iptables -I INPUT 1 -s "$SRC_IP" -j DROP
    fi
    if ! iptables -C FORWARD -s "$SRC_IP" -j DROP 2>/dev/null; then
        iptables -I FORWARD 1 -s "$SRC_IP" -j DROP
    fi
    echo "$TS cowrie-firewall-drop.sh [ADD] Blocked $SRC_IP (INPUT+FORWARD)" >> "$LOG_FILE"
elif [ "$ACTION" = "delete" ]; then
    iptables -D INPUT -s "$SRC_IP" -j DROP 2>/dev/null || true
    iptables -D FORWARD -s "$SRC_IP" -j DROP 2>/dev/null || true
    echo "$TS cowrie-firewall-drop.sh [DEL] Unblocked $SRC_IP (INPUT+FORWARD)" >> "$LOG_FILE"
fi
