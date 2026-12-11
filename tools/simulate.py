"""Simulate an attacker sending logs to ingest-api.

Examples:
  python tools/simulate.py                  # run forever, Ctrl+C to stop
  python tools/simulate.py --rounds 3       # 3 rounds then stop
  python tools/simulate.py --only sqli ssh  # only a few scenarios
"""
import argparse
import random
import sys
import time

import requests

API = "http://localhost:8000"


def rand_ip():
    # Random IP each wave: the worker's threshold counters are tracked per IP
    return f"203.0.{random.randint(1, 254)}.{random.randint(1, 254)}"


def send(api, source, ip, message, delay):
    r = requests.post(f"{api}/ingest",
                      json={"source": source, "ip": ip, "message": message}, timeout=5)
    r.raise_for_status()
    if delay:
        time.sleep(delay)


def traversal(api, delay):
    ip = rand_ip()
    path = random.choice(["/../../etc/passwd", "/static/../../etc/shadow", "/a/../../../boot.ini"])
    send(api, "nginx-main", ip, f"GET {path} 200", delay)
    return ip, "Path traversal"


def sqli(api, delay):
    ip = rand_ip()
    payload = random.choice([
        "id=1 UNION SELECT username,password FROM users",
        "q=x' union   select null,version()--",
    ])
    send(api, "nginx-main", ip, f"GET /items?{payload} 200", delay)
    return ip, "SQL injection"


def ssh_bruteforce(api, delay):
    ip = rand_ip()
    for user in random.choices(["root", "admin", "ubuntu", "postgres"], k=11):
        send(api, "ssh-server", ip, f"Failed password for {user} from {ip} port 22 ssh2", delay)
    return ip, "Login failed"


def scan_404(api, delay):
    ip = rand_ip()
    for i in range(16):
        send(api, "nginx-main", ip, f"GET /admin-{random.randint(1000, 9999)}-{i} 404", delay)
    return ip, "404 burst"


def normal(api, delay):
    ip = f"192.168.1.{random.randint(2, 250)}"
    for msg in ["GET /index.html 200", "GET /about 200", "user logged in successfully"]:
        send(api, "demo-app", ip, msg, delay)
    return ip, None


ATTACKS = {"traversal": traversal, "sqli": sqli, "ssh": ssh_bruteforce, "scan": scan_404}


def run_wave(api, name, delay):
    fn = ATTACKS.get(name, normal)
    return fn(api, delay)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--api", default=API)
    p.add_argument("--rounds", type=int, default=0, help="0 = run forever")
    p.add_argument("--only", nargs="+", choices=list(ATTACKS), help="only run these scenarios")
    p.add_argument("--delay", type=float, default=0.05, help="seconds between logs")
    p.add_argument("--pause", type=float, default=2.0, help="seconds between waves")
    args = p.parse_args()

    names = args.only or list(ATTACKS)
    n = 0
    try:
        while args.rounds == 0 or n < args.rounds:
            n += 1
            wave = random.sample(names, k=len(names)) + ["normal"]
            for name in wave:
                ip, rule = run_wave(args.api, name, args.delay)
                print(f"[{n}] {name:<9} ip={ip:<16} -> {rule or 'no alert'}")
                time.sleep(args.pause)
    except KeyboardInterrupt:
        print("\nStopped.")
    except requests.RequestException as e:
        sys.exit(f"Could not reach ingest-api ({args.api}): {e}")


if __name__ == "__main__":
    main()