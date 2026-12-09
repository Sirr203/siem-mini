# SIEM mini

Hệ thống thu thập log, phát hiện tấn công và cảnh báo realtime, chạy hoàn toàn local bằng Docker Compose. Không phụ thuộc dịch vụ bên ngoài.

Log đi qua pipeline bất đồng bộ: **ingest-api → Redis queue → rule-engine → Postgres → dashboard (WebSocket)**.

## Kiến trúc

```mermaid
flowchart LR
    S[Nguồn log<br/>nginx / ssh / app] -->|HTTP POST /ingest| I[ingest-api]
    I -->|ghi raw_logs| P[(Postgres)]
    I -->|LPUSH id| Q[(Redis queue)]
    Q -->|BRPOP| R[rule-engine]
    R -->|đọc log, ghi alerts| P
    R -->|PUBLISH alerts:new| Q
    Q -->|SUBSCRIBE| W[web]
    W -->|WebSocket| D[Dashboard]
    D -->|REST + JWT| W
    W --> P
```

| Service | Vai trò |
|---|---|
| `ingest-api` | Nhận log, validate, ghi `raw_logs`, đẩy id vào queue |
| `rule-engine` | Worker lấy id từ queue, chạy rule (regex và ngưỡng theo cửa sổ trượt), sinh alert |
| `web` | Đăng nhập JWT, CRUD rule, xem alert/log, đổi trạng thái alert, WebSocket realtime, phục vụ dashboard |
| `postgres` | Lưu `users`, `sources`, `raw_logs`, `rules`, `alerts` |
| `redis` | Hàng đợi ingest ↔ engine, bộ đếm ngưỡng, pub/sub alert |

## Chạy thử

```bash
cp .env.example .env        # sửa JWT_SECRET: openssl rand -hex 32
docker compose up -d --build
```

Áp schema và dữ liệu mẫu (lần đầu):
```bash
for f in db/00*.sql; do docker compose exec -T postgres psql -U siem -d siem < "$f"; done
```

- Dashboard: http://localhost:8001 (tài khoản dev `admin@siem.local` / `admin123`, **đổi trước khi công khai**)
- Ingest API: http://localhost:8000/docs

Bắn log giả lập tấn công:
```bash
python tools/simulate.py --rounds 3
```

## Rule mẫu

| Rule | Điều kiện | Mức độ |
|---|---|---|
| Path traversal | log chứa `../` | CRITICAL |
| SQL injection | log chứa `union select` | CRITICAL |
| Login failed | 10 lần thất bại / 1 IP / 5 phút | HIGH |
| 404 burst | 15 lần 404 / 1 IP / 60 giây | MEDIUM |

Rule thêm, sửa, xóa qua API hoặc `PUT /rules/{id}`. Worker nạp lại rule mỗi 10 giây nên không cần restart.

## Điểm thiết kế đáng chú ý

- **Bất đồng bộ:** ingest chỉ ghi DB và đẩy id vào queue rồi trả lời ngay. Việc phân tích nằm ở worker.
- **Ghi DB trước, phát sau:** id chỉ được đẩy vào queue sau khi transaction commit, nên worker không bao giờ gặp id chưa tồn tại. Alert cũng ghi DB trước khi phát lên WebSocket, nên dashboard mất kết nối vẫn bù lại được khi nối lại.
- **Idempotent:** ràng buộc `UNIQUE (rule_id, log_id)` trên `alerts` làm cho xử lý lại cùng một log không sinh alert trùng.
- **Rule theo ngưỡng:** sorted set trong Redis làm cửa sổ trượt cho từng cặp (rule, IP), và chỉ báo một lần mỗi cửa sổ để không spam.
- **Bảo mật:** mật khẩu bcrypt, thông báo lỗi đăng nhập giống nhau cho sai email và sai mật khẩu, phân quyền admin/viewer (401 và 403 tách bạch), regex rule được validate trước khi lưu, truy vấn tham số hóa, dashboard chỉ dùng `textContent` (log do kẻ tấn công kiểm soát), token WebSocket gửi trong tin nhắn đầu chứ không đặt trên URL.

## Kiểm thử

- Unit test cho khớp rule: `cd rule-engine && pytest`
- Integration test đi qua cả pipeline thật (bắn log, chờ alert, kiểm tra auth, phân quyền, WebSocket):
  ```bash
  cd tests/integration && pytest -v
  ```
  Hiện có <điền số test> test.

## Load test

```bash
python tools/loadtest.py -n 10000 -w 20
```

Môi trường: GitHub Codespaces, <điền nproc>-core, chạy cùng lúc cả 5 service và script bắn log.

| Chỉ số | Kết quả |
|---|---|
| Log gửi / thành công | 10.000 / 10.000 (0 lỗi) |
| Throughput ingest | ~309 log/giây |
| Latency ingest | p50 59ms, p95 104ms, p99 154ms |
| Hàng đợi | worker theo kịp, queue không tồn đọng |

<Nếu bạn đo thêm tốc độ worker: "Worker xử lý khoảng X log/giây khi dọn queue tồn đọng 5.000 log.">

Đây là số đo trên máy cấu hình thấp, chỉ mang tính tham khảo.

## Hạn chế đã biết

- Token WebSocket chỉ kiểm tra lúc kết nối, kết nối đang mở vẫn sống sau khi token hết hạn.
- Queue Redis không lưu bền: nếu Redis bị tạo lại, các id chưa xử lý bị mất (log vẫn còn trong Postgres).
- Regex phức tạp có thể chạy chậm (ReDoS). Chỉ admin được tạo rule.
- Tìm kiếm log dùng `ILIKE`, chậm dần khi bảng lớn.
- Mật khẩu mặc định chỉ dành cho dev.