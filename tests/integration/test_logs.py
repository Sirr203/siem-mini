import os
import random
import uuid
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
    return requests.get(f"{WEB}/logs", params=params, headers=admin, timeout=5)


@pytest.fixture(scope="module")
def seeded():
    """3 logs contain the same marker: 2 from nginx-main, 1 from demo-app. Matches no rules."""
    marker = f"mk{uuid.uuid4().hex[:10]}"
    ip = f"10.{random.randint(100, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    ids = []
    for source in ["nginx-main", "nginx-main", "demo-app"]:
        r = requests.post(f"{API}/ingest", json={
            "source": source, "ip": ip,
            "message": f"visit {marker} page",
            "raw": f"RAW-{marker}",
        }, timeout=5)
        assert r.status_code == 201
        ids.append(r.json()["id"])
    return {"marker": marker, "ip": ip, "ids": ids}


def test_logs_require_token():
    assert requests.get(f"{WEB}/logs", timeout=5).status_code == 401


def test_search_finds_log_case_insensitive(admin, seeded):
    assert get(admin, q=seeded["marker"]).json()["total"] == 3
    assert get(admin, q=seeded["marker"].upper()).json()["total"] == 3


def test_wildcards_are_literal(admin, seeded):
    # "%" and "_" must be treated as literal characters, not wildcards
    assert get(admin, q=seeded["marker"] + "%").json()["total"] == 0
    assert get(admin, q=seeded["marker"][:-1] + "_").json()["total"] == 0


def test_filter_by_ip_and_source(admin, seeded):
    assert get(admin, ip=seeded["ip"]).json()["total"] == 3
    items = get(admin, ip=seeded["ip"], source="nginx-main").json()["items"]
    assert len(items) == 2
    assert all(i["source"] == "nginx-main" for i in items)
    assert get(admin, ip=seeded["ip"], source="ssh-server").json()["total"] == 0


def test_pagination(admin, seeded):
    p1 = get(admin, q=seeded["marker"], limit=2, offset=0).json()
    p2 = get(admin, q=seeded["marker"], limit=2, offset=2).json()
    assert p1["total"] == p2["total"] == 3
    assert len(p1["items"]) == 2 and len(p2["items"]) == 1
    ids = [i["id"] for i in p1["items"] + p2["items"]]
    assert len(set(ids)) == 3
    assert ids == sorted(ids, reverse=True)  # newest first


def test_time_filter(admin, seeded):
    now = datetime.now(timezone.utc)
    future = (now + timedelta(hours=1)).isoformat()
    past = (now - timedelta(hours=1)).isoformat()
    assert get(admin, ip=seeded["ip"], since=future).json()["total"] == 0
    assert get(admin, ip=seeded["ip"], since=past).json()["total"] == 3
    assert get(admin, ip=seeded["ip"], until=past).json()["total"] == 0


def test_detail_includes_raw(admin, seeded):
    r = requests.get(f"{WEB}/logs/{seeded['ids'][0]}", headers=admin, timeout=5)
    assert r.status_code == 200
    assert r.json()["raw"] == f"RAW-{seeded['marker']}"
    assert r.json()["ip"] == seeded["ip"]
    assert "raw" not in get(admin, q=seeded["marker"]).json()["items"][0]


def test_detail_missing_is_404(admin):
    assert requests.get(f"{WEB}/logs/999999999", headers=admin, timeout=5).status_code == 404


def test_invalid_params_are_422(admin):
    assert get(admin, limit=0).status_code == 422
    assert get(admin, limit=1000).status_code == 422
    assert get(admin, ip="999.1.1.1").status_code == 422
    assert get(admin, since="2026-12-01T00:00:00Z", until="2026-11-01T00:00:00Z").status_code == 422