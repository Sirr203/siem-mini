"""Load test: send N logs to ingest-api, measure throughput and time for the worker to drain the queue.

  python tools/loadtest.py                      # 10000 logs, 20 threads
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
    ("nginx-main", "GET /../../etc/passwd 200"),       # matches Path traversal
    ("ssh-server", "Failed password for root"),        # matches Login failed (threshold-based)
    ("nginx-main", "GET /missing 404"),                # matches 404 burst (threshold-based)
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
        print(f"Warning: the queue already has {backlog} logs; drain-time measurements will be skewed.")

    per = args.total // args.workers
    total = per * args.workers
    print(f"Sending {total} logs with {args.workers} threads...")

    t0 = time.perf_counter()
    with ThreadPoolExecutor(args.workers) as ex:
        results = list(ex.map(worker_job, [(args.api, per, i) for i in range(args.workers)]))
    send_time = time.perf_counter() - t0

    lat = sorted(x for r in results for x in r[0])
    errors = sum(r[1] for r in results)
    ok = total - errors

    # Wait for the worker to drain the queue
    t1 = time.perf_counter()
    peak = rds.llen(QUEUE)
    while rds.llen(QUEUE) > 0 and time.perf_counter() - t1 < 600:
        time.sleep(0.2)
    drain_time = time.perf_counter() - t1
    time.sleep(1)  # the last log may still be processing

    def pct(p):
        return lat[min(len(lat) - 1, int(len(lat) * p))] * 1000

    print()
    print(f"Ingest:   {ok}/{total} successful, {errors} errors")
    print(f"          {ok / send_time:.0f} logs/sec ({send_time:.1f}s)")
    print(f"          latency p50={pct(0.50):.0f}ms  p95={pct(0.95):.0f}ms  p99={pct(0.99):.0f}ms")
    print(f"Queue:    {peak} logs remaining when sending stopped; worker drained them in {drain_time:.1f}s")
    if peak:
        print(f"Worker:   ~{peak / max(drain_time, 0.001):.0f} logs/sec (estimated while draining the queue)")


if __name__ == "__main__":
    main()