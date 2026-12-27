# NetAudit — Cisco IOS/IOS-XE Configuration Security Auditor

[![CI](https://github.com/LyVuDue/NetAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/LyVuDue/NetAudit/actions/workflows/ci.yml)

Công cụ kiểm toán ngữ cảnh cấu hình thiết bị mạng Cisco (Router / Switch L2–L3) đối chiếu đồng thời **CIS Cisco IOS Benchmark** và **NIST SP 800-53** — viết thuần Node.js (Zero-Dependency), hỗ trợ cả **Web UI 4 Tab** và **CLI / Fleet Batch Audit**.

![NetAudit Architecture](docs/architecture.drawio.png)

## Tính năng chính
- **21 tiêu chí kiểm toán bảo mật & phân tích ngữ cảnh (Stateful Config Analysis):**
  - Management Plane (SSHv2, Telnet, `enable secret`, `exec-timeout`, VTY `access-class`, HTTP server, AAA).
  - Layer 2 Security (DHCP Snooping, Port Security trên 100% cổng access hoạt động, Native VLAN, BPDU Guard, cổng bỏ trống).
  - **Semantic ACL Analyzer:** Phát hiện **Orphaned ACL (`L3-4.3`)** (khai báo ACL nhưng quên gắn `ip access-group`/`access-class`/NAT) và **ACL Rule Shadowing (`L3-4.4`)** (`permit ip any any` đặt phía trên làm vô hiệu hóa các dòng `deny` bên dưới).
- **Fleet Batch Audit (`--fleet` / Tab 4):** Quét đồng loạt toàn bộ thư mục cấu hình Router/Switch, tính điểm trung bình toàn mạng và xếp hạng thiết bị rủi ro nhất.
- **Tự động sinh Script Hardening (`.ios`) & So sánh Before/After (`/api/diff`).**

## Cách chạy
- **Web UI:** Nhấp đúp `Mo_NetAudit.cmd` (hoặc `node server.js --open` tại `http://127.0.0.1:4101`).
- **CLI:**
  ```bash
  node cli.js samples/vulnerable-switch.cfg --html report.html --fix hardening.ios
  node cli.js --fleet samples/
  ```
- **Kiểm thử tự động:** `node --test`
