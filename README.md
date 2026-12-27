# NetAudit Pro — Cisco IOS/IOS-XE Configuration Security Auditor

Công cụ kiểm toán bảo mật cấu hình thiết bị mạng Cisco (Router / Switch L2–L3) dựa trên **CIS Cisco IOS Benchmark** — viết thuần Node.js (Zero-Dependency), hỗ trợ cả **Web UI** lẫn **CLI** (CI/CD).

## Tính năng chính
- Phân tích `show running-config` và kiểm tra **19+ quy tắc bảo mật thực chiến** (Management Plane, Layer 2 Security, Access Control, Services & Telemetry).
- Chấm điểm an ninh `0–100` (Hạng `A+` → `F`), chỉ rõ dòng cấu hình lỗi và sinh sẵn **lệnh khắc phục Cisco IOS CLI** có thể sao chép ngay.
- Xuất báo cáo điều hành dạng **HTML** (dùng gửi khách hàng/giảng viên) và **JSON**.

## Chạy nhanh
- **Web UI:** Nhấp đúp `Mo_NetAudit.cmd` (hoặc chạy `node server.js` rồi mở `http://127.0.0.1:4101`).
- **CLI:** `node cli.js samples/vulnerable-switch.cfg --html report.html`
- **Kiểm thử:** `node --test`
