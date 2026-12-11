import os
import random
import time

import psycopg
import pytest
import requests

API = os.getenv("API_URL", "http://localhost:8000")
DB = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")


@pytest.fixture(scope="module")
def db():
    with psycopg.connect(DB, autocommit=True) as conn:
        yield conn


def random_ip():
    # Random IP on each run so old counters in Redis do not affect the test
    return f"10.{random.randint(100, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def send(source, ip, message):
    return requests.post(
        f"{API}/ingest",
        json={"source": source, "ip": ip, "message": message},
        timeout=5,
    )


def alerts_for(db, ip):
    rows = db.execute(
        """
        SELECT r.name, a.severity
        FROM alerts a JOIN rules r ON r.id = a.rule_id
        WHERE host(a.ip) = %s
        """,
        (ip,),
    ).fetchall()
    return rows


def wait_for_alert(db, ip, rule, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(name == rule for name, _ in alerts_for(db, ip)):
            return True
        time.sleep(0.3)
    return False


def flush_queue(db):
    """The queue is FIFO and there is only 1 worker: when the 'sentinel' IP alert
    appears, every log sent before it has already been processed."""
    ip = random_ip()
    send("nginx-main", ip, "GET /../sentinel 200")
    assert wait_for_alert(db, ip, "Path traversal"), "worker did not process the sentinel"


# ---------- Rules that match immediately ----------

def test_path_traversal_creates_critical_alert(db):
    ip = random_ip()
    r = send("nginx-main", ip, "GET /../../etc/passwd 200")
    assert r.status_code == 201
    assert r.json()["queued"] is True
    assert wait_for_alert(db, ip, "Path traversal")
    assert ("Path traversal", "CRITICAL") in alerts_for(db, ip)


def test_sql_injection_creates_critical_alert(db):
    ip = random_ip()
    send("nginx-main", ip, "GET /items?id=1 UNION SELECT password FROM users")
    assert wait_for_alert(db, ip, "SQL injection")
    assert ("SQL injection", "CRITICAL") in alerts_for(db, ip)


def test_normal_log_creates_no_alert(db):
    ip = random_ip()
    send("demo-app", ip, "user opened homepage")
    flush_queue(db)
    assert alerts_for(db, ip) == []


# ---------- Threshold-based rules ----------

def test_login_failed_needs_10_attempts(db):
    ip = random_ip()
    for _ in range(9):
        send("ssh-server", ip, "Failed password for root")
    flush_queue(db)
    assert alerts_for(db, ip) == [], "no alert after 9 attempts"

    send("ssh-server", ip, "Failed password for root")
    assert wait_for_alert(db, ip, "Login failed")

    send("ssh-server", ip, "Failed password for root")  # 11th attempt
    flush_queue(db)
    rows = [a for a in alerts_for(db, ip) if a[0] == "Login failed"]
    assert len(rows) == 1, "the 11th attempt must not alert again"
    assert rows[0][1] == "HIGH"


def test_login_failed_counts_per_ip(db):
    ip_a, ip_b = random_ip(), random_ip()
    for _ in range(9):
        send("ssh-server", ip_a, "Failed password for root")
    send("ssh-server", ip_b, "Failed password for root")
    flush_queue(db)
    assert alerts_for(db, ip_a) == []
    assert alerts_for(db, ip_b) == []


def test_404_burst_after_15_requests(db):
    ip = random_ip()
    for i in range(14):
        send("nginx-main", ip, f"GET /missing-{i} 404")
    flush_queue(db)
    assert alerts_for(db, ip) == []

    send("nginx-main", ip, "GET /missing-last 404")
    assert wait_for_alert(db, ip, "404 burst")
    assert ("404 burst", "MEDIUM") in alerts_for(db, ip)


# ---------- ingest-api validation ----------

def test_unknown_source_returns_404():
    assert send("khong-ton-tai", "10.0.0.1", "test").status_code == 404


def test_invalid_ip_returns_422():
    assert send("nginx-main", "999.1.1.1", "test").status_code == 422


def test_empty_message_returns_422():
    assert send("nginx-main", "10.0.0.1", "").status_code == 422