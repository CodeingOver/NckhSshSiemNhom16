#!/bin/bash
# Chuyển hướng trực tiếp TCP 22 -> Container Cowrie (172.28.0.10:2222)
# Giữ nguyên 100% địa chỉ IP thật của kẻ tấn công (tránh lỗi IP gateway Docker 172.18.0.1)
set -e

COWRIE_IP="172.28.0.10"
COWRIE_PORT="2222"

# Bật IP forwarding để định tuyến DNAT vào subnet Docker cô lập
sysctl -w net.ipv4.ip_forward=1

# Chuyển tiếp lưu lượng từ bên ngoài vào cổng 22 thẳng tới container Cowrie
iptables -t nat -C PREROUTING -p tcp --dport 22 -j DNAT --to-destination "${COWRIE_IP}:${COWRIE_PORT}" 2>/dev/null ||   iptables -t nat -A PREROUTING -p tcp --dport 22 -j DNAT --to-destination "${COWRIE_IP}:${COWRIE_PORT}"

# Cho phép gói tin đi qua bảng FORWARD tới container Cowrie
iptables -C FORWARD -p tcp -d "${COWRIE_IP}" --dport "${COWRIE_PORT}" -j ACCEPT 2>/dev/null ||   iptables -A FORWARD -p tcp -d "${COWRIE_IP}" --dport "${COWRIE_PORT}" -j ACCEPT

# Lưu quy tắc bền vững sau khi khởi động lại
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save
fi
echo "[+] Đã áp dụng định tuyến DNAT TCP 22 -> ${COWRIE_IP}:${COWRIE_PORT}"
