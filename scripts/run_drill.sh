#!/bin/bash
# Kịch bản bọc ghi lại mốc thời gian t_attack_start (UTC) phục vụ đo MTTD/MTTC
# Cú pháp: ./run_drill.sh <KICH_BAN> <LAN_CHAY> <LENH_TAN_CONG>
if [ "$#" -lt 3 ]; then
    echo "Cách dùng: $0 <KICH_BAN> <LAN_CHAY> <LENH_TAN_CONG>"
    exit 1
fi

SCENARIO=$1
RUN_ID=$2
shift 2
T_START=$(date -u '+%Y-%m-%dT%H:%M:%S.%3NZ')
echo "$SCENARIO,$RUN_ID,$T_START" >> attack_runs.csv
echo "[+] Bắt đầu $SCENARIO - Lần $RUN_ID lúc $T_START"
eval "$@"
