# Phát hiện và Ứng phó Tấn công Dò Mật khẩu SSH trên Máy chủ Phòng thí nghiệm bằng SIEM Mã nguồn mở

Dự án của **Nhóm 16 (Lớp `D23CNTT04` — TDMU)** cho học phần Điện toán đám mây (`LING042`) và đề tài NCKH Sinh viên (`2026003427`). Hệ thống triển khai kiến trúc phòng thủ chiều sâu 3 phân vùng trên Microsoft Azure: hứng lưu lượng quét SSH cổng `22` bằng bẫy **Cowrie Honeypot** chạy trong Docker cô lập (giữ nguyên 100% IP nguồn thật qua `iptables PREROUTING DNAT`), bảo vệ cổng SSH quản trị thật `2222` theo nguyên lý **Zero Trust** (`Ed25519` + `2FA TOTP` + `Fail2ban`), và tích hợp cụm giám sát **Wazuh SIEM v4.9.2** (`vm-wazuh-siem`) kèm bộ quy tắc PCRE2 (`local_rules.xml`) cùng **Playbook 1 (`cowrie-firewall-drop.sh`)** chặn IP tấn công tự động chuẩn NIST SP 800-61 Rev. 2.

Trong 14 ngày vận hành thực nghiệm trên Azure (`23/11 – 07/12/2026`, chi phí máy chủ mục tiêu `~0,05 USD/ngày`), hệ thống ghi nhận **532.335 sự kiện JSON**, **48.283 phiên TCP**, **2.576 IP duy nhất** (`2.511` IP botnet từ `117` quốc gia + `65` IP máy quét hợp pháp), chặn tuyệt đối `3.069` gói Proxy (`0` rò rỉ) và giữ `0` phiên đăng nhập trái phép trên cổng quản trị `2222` (mức độ phơi nhiễm sự kiện trên cổng `2222` có Fail2ban bảo vệ thấp hơn **99,27%** so với cổng bẫy `22` — lưu ý đây là chênh lệch mức độ phơi nhiễm giữa hai phân vùng khác vai trò, không phải phép thử A/B cô lập riêng thao tác đổi cổng). Ngày `11/12/2026`, nhóm đã triển khai và kiểm chứng thực tế cụm **Wazuh SIEM v4.9.2** trên cùng mạng riêng VNet (`172.16.0.5 ↔ 172.16.0.4`), ghi nhận **541 cảnh báo** (`406` cảnh báo mức Level 12+, `223` sự kiện khớp bộ luật tùy biến `100104/100105`) và xác thực **Playbook 1** tự động chèn quy tắc `iptables DROP` chặn thành công 03 IP botnet thực tế.

## Yêu cầu

- **Hệ điều hành máy chủ đích:** Ubuntu Server 24.04 LTS (`vm-cowrie-target`: Azure `Standard_B1s` — 1 vCPU, 1 GB RAM, 2 GB Swap; `vm-wazuh-siem`: Azure `Standard_D2s_v3` — 2 vCPU, 8 GB RAM, 64 GB SSD).
- **Công cụ cục bộ / CI:** Python `3.12` (tương thích `3.10+`), `pip`, `bash`, `git`.
- **Công cụ triển khai hạ tầng:** Docker Engine & Docker Compose v2, `iptables`, `fail2ban`, `libpam-google-authenticator`, Wazuh All-in-One & Agent `v4.9.2`.
- **Tài khoản đám mây:** Microsoft Azure (Azure for Students) cấu hình NSG chỉ mở Inbound `TCP 22` và `TCP 2222` (cổng Wazuh `1514/1515` chỉ giao tiếp nội bộ VNet).

## Cài đặt và chạy

### 1. Cài đặt môi trường Python và chạy thử phân tích log mẫu trên máy cá nhân

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 scripts/analyze_cowrie_4weeks.py "tests/fixtures/sample_cowrie.json"
```

### 2. Triển khai các lớp phòng thủ trên máy chủ Ubuntu (Azure VM)

1. **Tăng cứng SSH quản trị (cổng `2222`):** Áp dụng `configs/ssh/sshd_config.hardened` và `configs/ssh/pam_sshd_snippet`, sau đó tạo khóa TOTP bằng `google-authenticator -t -d -f -r 3 -R 30 -W`.
2. **Dựng bẫy Cowrie & định tuyến giữ IP thật:**
   ```bash
   docker compose -f configs/cowrie/docker-compose.yml up -d
   sudo bash configs/cowrie/iptables_dnat.sh
   ```
3. **Kích hoạt Fail2ban biên host:** Sao chép `configs/fail2ban/jail.local` vào `/etc/fail2ban/jail.local` và chạy `sudo systemctl enable --now fail2ban`.
4. **Cấu hình Wazuh SIEM & Playbooks:** Nạp `configs/wazuh/local_rules.xml` (chuẩn PCRE2) và `configs/wazuh/ossec_manager_active_response.xml` lên Wazuh Manager (`vm-wazuh-siem`); chép `playbooks/cowrie-firewall-drop.sh` (đã kiểm chứng thực tế) cùng `host-isolate.sh`, `forensic-triage.sh` vào `/var/ossec/active-response/bin/` trên `vm-cowrie-target`.

Tài liệu hướng dẫn chi tiết từng bước xem tại [`docs/huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md`](docs/huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md).

## Biến môi trường

Sao chép `.env.example` thành `.env` và điền giá trị phù hợp với hạ tầng của bạn (tệp `.env` đã bị loại trừ trong `.gitignore`, tuyệt đối không commit IP công khai thật hoặc khóa bí mật lên repo):

```bash
cp .env.example .env
```

Các biến chính trong `.env.example`: `AZURE_VM_PUBLIC_IP`, `SSH_ADMIN_PORT`, `ADMIN_WHITELIST_CIDR`, `COWRIE_CONTAINER_IP`, `WAZUH_MANAGER_IP`, `COWRIE_LOG_GLOB`.

## Chạy test

Chạy toàn bộ bộ kiểm thử tự động (kiểm tra logic phân tích log Cowrie, cú pháp XML Wazuh, cú pháp Bash script và kiểm tra chống lộ IP công khai thật):

```bash
pytest -q
```

## Cấu trúc thư mục

```text
nckhsshsiemnhom16/
├── .github/workflows/ci.yml       # Workflow GitHub Actions chạy pytest tự động
├── .env.example                   # Mẫu biến môi trường (không chứa giá trị thật)
├── .gitignore                     # Loại trừ __pycache__, .pyc, .env, log thô
├── AI_USE.md                      # Khai báo minh bạch việc sử dụng công cụ AI
├── README.md                      # Tài liệu tổng quan và hướng dẫn chạy
├── requirements.txt               # Ghim phiên bản thư viện Python
├── configs/
│   ├── cowrie/                    # docker-compose.yml & iptables_dnat.sh (172.28.0.10)
│   ├── fail2ban/                  # jail.local (backend systemd cho cổng 2222)
│   ├── ssh/                       # sshd_config.hardened & pam_sshd_snippet
│   └── wazuh/                     # ossec_agent_snippet.xml, local_rules.xml (PCRE2), active_response
├── docs/
│   └── huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md
├── playbooks/                     # cowrie-firewall-drop.sh (PB1 live), host-isolate.sh, forensic-triage.sh
├── scripts/                       # analyze_cowrie_4weeks.py, low_and_slow_ssh.py, run_drill.sh
└── tests/
    ├── fixtures/sample_cowrie.json
    ├── test_analyze_cowrie.py
    └── test_repo_integrity.py
```

## Thành viên và phần việc

| Thành viên | MSSV | Vai trò & Phần việc chính |
| :--- | :--- | :--- |
| **Chu Ngọc Long** (Nhóm trưởng) | `2324802010275` | Khởi tạo hạ tầng Microsoft Azure (VNet, VM, NSG, Cost Management); tăng cứng OpenSSH (`configs/ssh/`); triển khai kiểm chứng cụm Wazuh SIEM (`vm-wazuh-siem`), bộ luật PCRE2 `local_rules.xml` & Playbooks (`configs/wazuh/`, `playbooks/`); thiết lập CI, `.gitignore`, `.env.example`, `AI_USE.md`, `tests/test_repo_integrity.py` và tổng hợp báo cáo. |
| **Nguyễn Vương Hoàng Thịnh** | `2324802010357` | Triển khai Cowrie Honeypot trong Docker cô lập và khắc phục lỗi ẩn IP bằng `iptables` DNAT (`configs/cowrie/`); cấu hình Fail2ban (`configs/fail2ban/`); tích hợp Wazuh Agent & kiểm thử Playbook 1 (`cowrie-firewall-drop.sh`); phát triển và kiểm thử script phân tích dữ liệu 14 ngày (`scripts/analyze_cowrie_4weeks.py`, `tests/test_analyze_cowrie.py`, `tests/fixtures/sample_cowrie.json`) và thiết kế slide báo cáo. |
