import os
import random
import time
from datetime import datetime, timedelta, timezone

import pytest
import requests

WEB = os.getenv("WEB_URL", "http://localhost:8001")
API = os.getenv("API_URL", "http://localhost:8000")


@pytest.fixture(scope="module")
def admin():
    r = requests.post(f"{WEB}/auth/login",
                      json={"email": "admin@siem.local", "password": "admin123"}, timeout=5)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def get(admin, **params):
    return requests.get(f"{WEB}/alerts", params=params, headers=admin, timeout=5)


@pytest.fixture(scope="module")
def seeded_ip(admin):
    """One log matches 2 rules (Path traversal + SQL injection) -> exactly 2 CRITICAL alerts for this IP."""
    ip = f"10.{random.randint(100, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    requests.post(f"{API}/ingest", json={
        "source": "nginx-main", "ip": ip,
        "message": "GET /../x?id=1 UNION SELECT 1",
    }, timeout=5)
    deadline = time.time() + 10
    while time.time() < deadline:
        if get(admin, ip=ip).json()["total"] >= 2:
            return ip
        time.sleep(0.3)
    pytest.fail("worker did not produce 2 alerts")


def test_requires_token():
    assert requests.get(f"{WEB}/alerts", timeout=5).status_code == 401


def test_filter_by_ip_returns_shape(admin, seeded_ip):
    data = get(admin, ip=seeded_ip).json()
    assert data["total"] == 2
    item = data["items"][0]
    for key in ["id", "rule", "log_id", "ip", "severity", "status", "created_at", "message"]:
        assert key in item
    assert item["ip"] == seeded_ip
    assert {i["rule"] for i in data["items"]} == {"Path traversal", "SQL injection"}


def test_filter_by_severity(admin, seeded_ip):
    items = get(admin, ip=seeded_ip, severity="CRITICAL").json()["items"]
    assert len(items) == 2
    assert get(admin, ip=seeded_ip, severity="LOW").json()["total"] == 0


def test_pagination(admin, seeded_ip):
    p1 = get(admin, ip=seeded_ip, limit=1, offset=0).json()
    p2 = get(admin, ip=seeded_ip, limit=1, offset=1).json()
    assert p1["total"] == p2["total"] == 2
    assert len(p1["items"]) == len(p2["items"]) == 1
    assert p1["items"][0]["id"] != p2["items"][0]["id"]
    assert get(admin, ip=seeded_ip, limit=1, offset=2).json()["items"] == []


def test_time_filter(admin, seeded_ip):
    now = datetime.now(timezone.utc)
    future = (now + timedelta(hours=1)).isoformat()
    past = (now - timedelta(hours=1)).isoformat()
    assert get(admin, ip=seeded_ip, since=future).json()["total"] == 0
    assert get(admin, ip=seeded_ip, since=past).json()["total"] == 2
    assert get(admin, ip=seeded_ip, until=past).json()["total"] == 0


def test_since_after_until_is_422(admin):
    r = get(admin, since="2026-12-01T00:00:00Z", until="2026-11-01T00:00:00Z")
    assert r.status_code == 422


def test_invalid_params_are_422(admin):
    assert get(admin, severity="BANANA").status_code == 422
    assert get(admin, limit=0).status_code == 422
    assert get(admin, limit=1000).status_code == 422
    assert get(admin, ip="999.1.1.1").status_code == 422


def test_sorted_newest_first(admin, seeded_ip):
    items = get(admin, limit=50).json()["items"]
    times = [i["created_at"] for i in items]
    assert times == sorted(times, reverse=True)