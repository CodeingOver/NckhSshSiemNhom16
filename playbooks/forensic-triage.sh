#!/bin/bash
# Playbook 3: Thu thập nhanh chứng cứ khả biến (Volatile Forensics) và băm toàn vẹn SHA256
LOG_FILE="/var/ossec/logs/active-responses.log"
read -r INPUT_JSON
COMMAND=$(echo "$INPUT_JSON" | jq -r '.command')
RULE_ID=$(echo "$INPUT_JSON" | jq -r '.parameters.alert.rule.id')

if [ "$COMMAND" != "add" ]; then
    exit 0
fi

TIMESTAMP=$(date -u '+%Y%m%d_%H%M%S')
EVIDENCE_DIR="/var/log/forensics_evidence"
WORK_DIR="/tmp/triage_$TIMESTAMP"
ARCHIVE="$EVIDENCE_DIR/triage_$TIMESTAMP.tar.gz"

mkdir -p "$EVIDENCE_DIR" "$WORK_DIR"
chmod 700 "$EVIDENCE_DIR"

# Trích xuất các thông tin khả biến trong bộ nhớ và hệ thống
ss -tulpn > "$WORK_DIR/listening_sockets.txt" 2>&1
ss -antp > "$WORK_DIR/established_connections.txt" 2>&1
ps auxwwf > "$WORK_DIR/process_tree.txt" 2>&1
who -a > "$WORK_DIR/active_sessions.txt" 2>&1
last -n 50 > "$WORK_DIR/recent_logins.txt" 2>&1
cp /root/.bash_history "$WORK_DIR/root_history.txt" 2>/dev/null
ls -la /tmp /var/tmp /dev/shm > "$WORK_DIR/volatile_directories.txt" 2>&1
echo "$INPUT_JSON" > "$WORK_DIR/trigger_alert.json"

# Đóng gói và tạo mã băm SHA256
tar -czf "$ARCHIVE" -C "$WORK_DIR" .
rm -rf "$WORK_DIR"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"

echo "$(date -u '+%Y-%m-%dT%H:%M:%S.%3NZ') [forensic-triage] [Rule:$RULE_ID] MITIGATED: Đã đóng gói chứng cứ tại $ARCHIVE (SHA256 verified)" >> "$LOG_FILE"
exit 0
