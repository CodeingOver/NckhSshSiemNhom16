# Phát hiện và Ứng phó Tấn công Dò Mật khẩu SSH trên Máy chủ Phòng thí nghiệm bằng SIEM Mã nguồn mở

- **Học phần:** Điện toán đám mây (`LING042`) & Đề tài NCKH Sinh viên 2026–2027 (Mã QLKH: `2026003427`)
- **Đơn vị:** Viện Công nghệ số — Trường Đại học Thủ Dầu Một (TDMU)
- **Nhóm thực hiện:** Nhóm 16 — Lớp `D23CNTT04`
  - Chu Ngọc Long (`2324802010275` — Nhóm trưởng)
  - Nguyễn Vương Hoàng Thịnh (`2324802010357`)
- **Giảng viên hướng dẫn:** ThS. Nguyễn Đình Thọ

---

## 1. Tổng quan kiến trúc

Hệ thống áp dụng mô hình **Phòng thủ chiều sâu (Defense-in-Depth)** kết hợp **Đánh lừa chủ động** trên 3 phân vùng logic (triển khai thực nghiệm trên Microsoft Azure VM `Standard_B1s` — Ubuntu 24.04 LTS):

1. **Vùng 1 — Bẫy mạng cô lập Cowrie Honeypot (Docker):** Nhận toàn bộ lưu lượng quét cổng mặc định `TCP 22` thông qua chuyển hướng `iptables` DNAT vào subnet tĩnh `172.28.0.10:2222`, giữ nguyên 100% địa chỉ IP gốc của kẻ tấn công và ghi nhật ký `cowrie.json`.
2. **Vùng 2 — Dịch vụ OpenSSH quản trị thực (Zero Trust):** Chuyển sang cổng riêng `TCP 2222`, vô hiệu hóa mật khẩu tĩnh (`PasswordAuthentication no`), cấm đăng nhập `root`, bắt buộc đồng thời khóa `Ed25519` + mã 2FA `TOTP` (PAM RFC 6238) và bảo vệ biên host bằng `Fail2ban`.
3. **Vùng 3 — Trung tâm giám sát Wazuh SIEM & Active Response:** Thu thập `cowrie.json` và `/var/log/auth.log`, đối chiếu bộ quy tắc tự viết `local_rules.xml` ánh xạ MITRE ATT&CK (bắt cả Brute-Force lẫn Low-and-Slow), tự động điều phối 03 Playbook chuẩn NIST SP 800-61 Rev. 2 (`firewall-drop`, `host-isolate.sh`, `forensic-triage.sh`).

---

## 2. Kết quả thực nghiệm PoC 14 ngày trên Microsoft Azure (23/11 – 07/12/2026)

| Chỉ tiêu | Kết quả ghi nhận |
| :--- | :--- |
| Tổng sự kiện nhật ký (`15` tệp `cowrie.json*`) | **532.335** sự kiện |
| Tổng phiên kết nối TCP trên cổng bẫy `22` | **48.283** phiên (cao điểm `8.149` phiên ngày `30/11`) |
| Địa chỉ IP duy nhất | **2.576 IP** (`2.511` botnet từ `117` quốc gia + `65` máy quét hợp pháp) |
| Tổng lệnh shell thu giữ | **174.886** lệnh (`31.551` `uname`, `8.035` `./filter`, `849` cấy khóa `mdrfckr`) |
| Yêu cầu SSH Proxy / SMTP Spam (`direct-tcpip`) | **5.023** lượt (`3.069` gói dữ liệu bị chặn, **0** rò rỉ) |
| Hiệu quả tách cổng SSH quản trị thực (`2222`) | Chỉ `353` lượt thử thất bại (giảm **99,27%** nhiễu), `0` đăng nhập trái phép |
| Chi phí hạ tầng Azure (`Standard_B1s` + Static IP) | **~0,05 USD/ngày** (gói Azure for Students) |

---

## 3. Cấu trúc mã nguồn và cấu hình

```text
nckhsshsiemnhom16/
├── README.md
├── .gitignore
├── configs/
│   ├── ssh/
│   │   ├── sshd_config.hardened               # Cấu hình OpenSSH Zero Trust (cổng 2222 + Ed25519 + 2FA)
│   │   └── pam_sshd_snippet                   # Tích hợp pam_google_authenticator.so
│   ├── cowrie/
│   │   ├── docker-compose.yml                 # Cowrie Honeypot trong mạng Docker cô lập tĩnh
│   │   └── iptables_dnat.sh                   # Định tuyến DNAT TCP 22 -> 172.28.0.10:2222 (giữ IP thật)
│   ├── fail2ban/
│   │   └── jail.local                         # Bảo vệ cổng SSH thực 2222 tại biên host
│   └── wazuh/
│       ├── ossec_agent_snippet.xml            # Cấu hình Agent đọc cowrie.json và /var/log/auth.log
│       ├── local_rules.xml                    # Bộ quy tắc phát hiện tự viết 100100–100201 (MITRE ATT&CK)
│       └── ossec_manager_active_response.xml  # Whitelist & điều phối 03 Playbook trên Wazuh Manager
├── playbooks/
│   ├── host-isolate.sh                        # Playbook 2: Cô lập mạng giữ kênh SIEM 1514/1515
│   └── forensic-triage.sh                     # Playbook 3: Thu thập chứng cứ khả biến + băm SHA256
├── scripts/
│   ├── analyze_cowrie_4weeks.py               # Script Python thống kê tự động dữ liệu cowrie.json
│   ├── run_drill.sh                           # Script bọc ghi mốc t_attack_start khi diễn tập Kali Linux
│   └── low_and_slow_ssh.py                    # Kịch bản diễn tập dò chậm Low-and-Slow (Paramiko)
└── docs/
    └── huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md  # Sổ tay hướng dẫn triển khai chi tiết
```

---

## 4. Hướng dẫn triển khai nhanh

1. **Tăng cứng SSH thực (cổng `2222`):** Áp dụng `configs/ssh/sshd_config.hardened` và `configs/ssh/pam_sshd_snippet`, khởi tạo mã QR TOTP bằng `google-authenticator -t -d -f -r 3 -R 30 -W`.
2. **Triển khai Cowrie Honeypot & NAT:** Khởi chạy `docker compose -f configs/cowrie/docker-compose.yml up -d`, sau đó chạy `sudo bash configs/cowrie/iptables_dnat.sh`.
3. **Bật Fail2ban:** Sao chép `configs/fail2ban/jail.local` vào `/etc/fail2ban/jail.local` và chạy `sudo systemctl enable --now fail2ban`.
4. **Cấu hình Wazuh SIEM & Playbooks:**
   - Nạp `configs/wazuh/local_rules.xml` và `configs/wazuh/ossec_manager_active_response.xml` lên Wazuh Manager.
   - Chép `playbooks/host-isolate.sh` và `playbooks/forensic-triage.sh` vào `/var/ossec/active-response/bin/` trên máy đích (`chown root:wazuh`, `chmod 750`).
5. **Phân tích dữ liệu nhật ký Cowrie:**
   ```bash
   python3 scripts/analyze_cowrie_4weeks.py "/opt/cowrie/var/log/cowrie/cowrie.json*"
   ```

Chi tiết đầy đủ từng bước cài đặt, kiểm thử `wazuh-logtest` và diễn tập đo `MTTD`/`MTTC` xem tại [`docs/huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md`](docs/huong_dan_thuc_hien_nckh_ssh_siem_nhom16.md).
