## TODO
- Ngày 2: schema DB + migration (5 bảng, index raw_logs)

- Ngày 3: seed data (1 admin, 3 sources, 3 rule mẫu)

- Ngày 4: viết POST /ingest (FastAPI), validate, ghi raw_logs

- Ngày 5: push id vào Redis queue, Dockerfile, đưa ingest-api vào compose

- Ngày 6: rule-engine, worker đọc queue (BRPOP), lấy log từ DB


- Ngày 7: ghi alert vào bảng alerts khi khớp rule, tránh alert trùng
