# NetAudit — Cisco IOS/IOS-XE Configuration Security Auditor

Công cụ kiểm toán bảo mật cấu hình thiết bị mạng Cisco (Router / Switch L2–L3) đối chiếu đồng thời **CIS Cisco IOS Benchmark** và **NIST SP 800-53** — viết thuần Node.js (Zero-Dependency), hỗ trợ cả **Web UI 3 Tab** và **CLI**.

## Tính năng chính
- **19 tiêu chí kiểm toán thực chiến:** Management Plane (SSHv2, Telnet, `enable secret`, `exec-timeout`, VTY `access-class`, HTTP server, AAA), Layer 2 Security (DHCP Snooping, Port Security trên toàn bộ cổng access, Native VLAN, BPDU Guard, cổng bỏ trống) và L3 ACL.
- **Ánh xạ kép CIS & NIST 800-53:** Gắn mã kiểm soát NIST (`IA-5`, `AC-17`, `AU-8`, `SC-7`, `CM-7`) và chấm điểm tuân thủ `0–100` (Hạng `A+` → `F`).
- **Tự động sinh Script Hardening (`.ios`):** Gom toàn bộ lệnh CLI khắc phục thành kịch bản `configure terminal ... end / write memory` sẵn sàng dán vào thiết bị.
- **So sánh cấu hình Before vs After (`/api/diff`):** Tính chênh lệch điểm, liệt kê lỗ hổng đã vá, còn tồn đọng và phát sinh mới.
- **Xuất báo cáo HTML & JSON** phục vụ bàn giao kiểm toán.

## Cách chạy
- **Web UI:** Nhấp đúp `Mo_NetAudit.cmd` (hoặc chạy `node server.js --open` tại `http://127.0.0.1:4101`).
- **CLI:**
  ```bash
  node cli.js samples/vulnerable-switch.cfg --html report.html --fix hardening.ios
  node cli.js samples/hardened-core.cfg --json
  ```
- **Kiểm thử tự động:** `node --test`
