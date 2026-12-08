## TODO
- Ngày 2: schema DB + migration (5 bảng, index raw_logs)

- Ngày 3: seed data (1 admin, 3 sources, 3 rule mẫu)

- Ngày 4: viết POST /ingest (FastAPI), validate, ghi raw_logs

- Ngày 5: push id vào Redis queue, Dockerfile, đưa ingest-api vào compose

- Ngày 6: rule-engine, worker đọc queue (BRPOP), lấy log từ DB

- Ngày 7: ghi alert vào bảng alerts khi khớp rule, tránh alert trùng

- Ngày 8: rule theo ngưỡng (10 login fail / 5 phút / 1 IP) dùng Redis counter

- Ngày 9: rule 404 dồn dập (MEDIUM), thêm rule vào DB, viết unit test cho matcher

- Ngày 10: test tích hợp: script bắn log giả, kiểm tra alert sinh đúng

- Ngày 11: auth JWT: POST /auth/login, kiểm tra mật khẩu bcrypt

- Ngày 12: CRUD /rules (admin sửa, viewer chỉ xem)

- Ngày 13: GET /alerts (filter severity, time, phân trang)

- Ngày 14: GET /logs (tìm kiếm, phân trang) + PATCH /alerts/{id} đổi trạng thái

- Ngày 15: WS /ws/alerts: worker publish alert lên Redis pub/sub, web đẩy xuống client"

- Ngày 16: dashboard HTML: trang login + danh sách alert (web phục vụ file tĩnh)

- Ngày 17: gắn WebSocket vào dashboard: alert mới tự hiện lên đầu bảng

- Ngày 18: nút xác nhận alert trên dashboard (PATCH /alerts/{id}) + trang xem log

- Ngày 19: script giả lập tấn công (tools/simulate.py) để demo dashboard"

- Ngày 20: load test: bắn 10k log, đo throughput ingest và tốc độ worker xử lý

- Ngày 21: ghi kết quả load test vào README, nghỉ/buffer