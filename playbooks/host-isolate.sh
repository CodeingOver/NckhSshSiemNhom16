#!/bin/bash
# Playbook 2: Cô lập mạng máy chủ nhưng giữ kết nối TCP 1514, 1515 về Wazuh Manager
LOG_FILE="/var/ossec/logs/active-responses.log"
MANAGER_IP="192.168.10.10" # Thay bằng IP thực của Wazuh Manager trong phòng lab

read -r INPUT_JSON
COMMAND=$(echo "$INPUT_JSON" | jq -r '.command')
RULE_ID=$(echo "$INPUT_JSON" | jq -r '.parameters.alert.rule.id')

log_msg() {
    echo "$(date -u '+%Y-%m-%dT%H:%M:%S.%3NZ') [host-isolate] [Rule:$RULE_ID] $1" >> "$LOG_FILE"
}

if [ "$COMMAND" = "add" ]; then
    log_msg "START_ISOLATION: Kích hoạt cô lập mạng, bảo lưu kênh SIEM tới $MANAGER_IP"

    iptables -N ISOLATION_CHAIN 2>/dev/null
    iptables -F ISOLATION_CHAIN

    # 1. Cho phép giao diện loopback nội bộ
    iptables -A ISOLATION_CHAIN -i lo -j ACCEPT
    iptables -A ISOLATION_CHAIN -o lo -j ACCEPT

    # 2. Bảo lưu kết nối 2 chiều với Wazuh Manager trên cổng 1514, 1515
    iptables -A ISOLATION_CHAIN -d "$MANAGER_IP" -p tcp -m multiport --dports 1514,1515 -j ACCEPT
    iptables -A ISOLATION_CHAIN -s "$MANAGER_IP" -p tcp -m multiport --sports 1514,1515 -j ACCEPT

    # 3. Chặn toàn bộ lưu lượng mạng còn lại
    iptables -A ISOLATION_CHAIN -j DROP

    # Chèn lên đầu bảng INPUT và OUTPUT nếu chưa có
    iptables -C INPUT -j ISOLATION_CHAIN 2>/dev/null || iptables -I INPUT 1 -j ISOLATION_CHAIN
    iptables -C OUTPUT -j ISOLATION_CHAIN 2>/dev/null || iptables -I OUTPUT 1 -j ISOLATION_CHAIN

    log_msg "MITIGATED: Đã cô lập hoàn toàn máy chủ mạng (giữ kênh 1514/1515)."

elif [ "$COMMAND" = "delete" ]; then
    iptables -D INPUT -j ISOLATION_CHAIN 2>/dev/null
    iptables -D OUTPUT -j ISOLATION_CHAIN 2>/dev/null
    iptables -F ISOLATION_CHAIN 2>/dev/null
    iptables -X ISOLATION_CHAIN 2>/dev/null
    log_msg "RECOVERED: Đã gỡ bỏ trạng thái cô lập máy chủ."
fi

exit 0
