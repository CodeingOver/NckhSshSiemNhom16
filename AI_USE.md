# Khai báo sử dụng công cụ AI (AI_USE)

Nhóm 16 (học phần Điện toán đám mây — `LING042`) khai báo minh bạch việc sử dụng công cụ AI hỗ trợ trong quá trình hoàn thiện kho mã nguồn và tài liệu:

| Công cụ AI | Phần việc hỗ trợ | Người kiểm tra lại | Cách kiểm chứng kết quả |
| :--- | :--- | :--- | :--- |
| **Google Gemini** | Gợi ý cấu trúc thư mục repo, rà soát cú pháp tệp cấu hình OpenSSH/Wazuh XML (`local_rules.xml`, `ossec_manager_active_response.xml`), chuẩn hóa `README.md` và workflow `.github/workflows/ci.yml`. | Chu Ngọc Long (`2324802010275`) | Kiểm tra trực tiếp trên VM Ubuntu 24.04 (`sshd -t`, `bash -n`), kiểm tra XML bằng `xml.etree.ElementTree`, và xác minh GitHub Actions CI chạy xanh trên từng Pull Request. |
| **Google Gemini** | Hỗ trợ tách hàm có thể kiểm thử trong `scripts/analyze_cowrie_4weeks.py`, gợi ý bộ test đơn vị `tests/test_analyze_cowrie.py` và tối ưu script thống kê nhật ký `cowrie.json`. | Nguyễn Vương Hoàng Thịnh (`2324802010357`) | Chạy `pytest -q` trên dữ liệu mẫu RFC 5737 (`tests/fixtures/sample_cowrie.json`), đồng thời chạy lại script trên 15 tệp nhật ký `cowrie.json*` thực tế từ Azure để đối chiếu tổng số phiên, số IP duy nhất và kết quả `fail2ban-client status sshd`. |

**Cam kết:** Không có bí mật, khóa cá nhân hay địa chỉ IP công khai thật của máy chủ nào được đưa vào kho mã nguồn công khai. Mọi thay đổi đều được hai thành viên rà soát qua Pull Request trước khi gộp vào nhánh `main`.
