"""Load test: bắn N log vào ingest-api, đo throughput và thời gian worker xử lý hết queue.

  python tools/loadtest.py                      # 10000 log, 20 luồng
  python tools/loadtest.py -n 2000 -w 10
"""
import argparse
import random
import statistics
import time
from concurrent.futures import ThreadPoolExecutor

import redis
import requests

QUEUE = "logs:queue"

MESSAGES = [
    ("nginx-main", "GET /index.html 200"),
    ("nginx-main", "GET /api/items?id=5 200"),
    ("demo-app", "user logged in successfully"),
    ("nginx-main", "GET /../../etc/passwd 200"),       # khớp Path traversal
    ("ssh-server", "Failed password for root"),        # khớp Login failed (theo ngưỡng)
    ("nginx-main", "GET /missing 404"),                # khớp 404 burst (theo ngưỡng)
]


def worker_job(args):
    api, n, seed = args
    rnd = random.Random(seed)
    s = requests.Session()
    lat, errors = [], 0
    for _ in range(n):
        source, msg = rnd.choice(MESSAGES)
        ip = f"198.18.{rnd.randint(0, 255)}.{rnd.randint(1, 254)}"
        t = time.perf_counter()
        try:
            r = s.post(f"{api}/ingest", json={"source": source, "ip": ip, "message": msg}, timeout=10)
            if r.status_code != 201:
                errors += 1
        except requests.RequestException:
            errors += 1
        lat.append(time.perf_counter() - t)
    return lat, errors


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--api", default="http://localhost:8000")
    p.add_argument("--redis", default="redis://localhost:6379/0")
    p.add_argument("-n", "--total", type=int, default=10000)
    p.add_argument("-w", "--workers", type=int, default=20)
    args = p.parse_args()

    rds = redis.Redis.from_url(args.redis, decode_responses=True)
    backlog = rds.llen(QUEUE)
    if backlog:
        print(f"Cảnh báo: queue đang có sẵn {backlog} log, số đo thời gian xử lý sẽ bị lệch.")

    per = args.total // args.workers
    total = per * args.workers
    print(f"Bắn {total} log bằng {args.workers} luồng...")

    t0 = time.perf_counter()
    with ThreadPoolExecutor(args.workers) as ex:
        results = list(ex.map(worker_job, [(args.api, per, i) for i in range(args.workers)]))
    send_time = time.perf_counter() - t0

    lat = sorted(x for r in results for x in r[0])
    errors = sum(r[1] for r in results)
    ok = total - errors

    # Chờ worker xử lý hết queue
    t1 = time.perf_counter()
    peak = rds.llen(QUEUE)
    while rds.llen(QUEUE) > 0 and time.perf_counter() - t1 < 600:
        time.sleep(0.2)
    drain_time = time.perf_counter() - t1
    time.sleep(1)  # log cuối cùng có thể còn đang được xử lý

    def pct(p):
        return lat[min(len(lat) - 1, int(len(lat) * p))] * 1000

    print()
    print(f"Ingest:   {ok}/{total} thành công, {errors} lỗi")
    print(f"          {ok / send_time:.0f} log/giây ({send_time:.1f}s)")
    print(f"          latency p50={pct(0.50):.0f}ms  p95={pct(0.95):.0f}ms  p99={pct(0.99):.0f}ms")
    print(f"Queue:    còn {peak} log khi ngừng bắn, worker xử lý hết sau {drain_time:.1f}s")
    if peak:
        print(f"Worker:   ~{peak / max(drain_time, 0.001):.0f} log/giây (ước tính trong lúc dọn queue)")


if __name__ == "__main__":
    main()