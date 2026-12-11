import os
import random
import time

import psycopg
import pytest
import requests

WEB = os.getenv("WEB_URL", "http://localhost:8001")
API = os.getenv("API_URL", "http://localhost:8000")
DB = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")


def login(email, password):
    r = requests.post(f"{WEB}/auth/login", json={"email": email, "password": password}, timeout=5)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def admin():
    return login("admin@siem.local", "admin123")


@pytest.fixture(scope="module")
def viewer():
    with psycopg.connect(DB, autocommit=True) as conn:
        conn.execute(
            """
            INSERT INTO users (email, password_hash, role)
            VALUES ('viewer@siem.local', crypt('viewer123', gen_salt('bf')), 'viewer')
            ON CONFLICT (email) DO NOTHING
            """
        )
    return login("viewer@siem.local", "viewer123")


@pytest.fixture(scope="module")
def alert_id(admin):
    ip = f"10.{random.randint(100, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    requests.post(f"{API}/ingest",
                  json={"source": "nginx-main", "ip": ip, "message": "GET /../x 200"}, timeout=5)
    deadline = time.time() + 10
    while time.time() < deadline:
        items = requests.get(f"{WEB}/alerts", params={"ip": ip}, headers=admin, timeout=5).json()["items"]
        if items:
            return items[0]["id"]
        time.sleep(0.3)
    pytest.fail("worker did not produce an alert")


def patch(alert_id, status, headers=None):
    return requests.patch(f"{WEB}/alerts/{alert_id}", json={"status": status},
                          headers=headers, timeout=5)


def test_requires_token(alert_id):
    assert patch(alert_id, "closed").status_code == 401


def test_admin_can_change_status(admin, alert_id):
    assert patch(alert_id, "acknowledged", admin).json() == {"id": alert_id, "status": "acknowledged"}
    assert patch(alert_id, "closed", admin).status_code == 200
    got = requests.get(f"{WEB}/alerts", params={"rule_id": 1, "status": "closed"},
                       headers=admin, timeout=5).json()["items"]
    assert alert_id in [i["id"] for i in got]


def test_viewer_cannot_change_status(viewer, alert_id):
    assert patch(alert_id, "open", viewer).status_code == 403


def test_invalid_status_is_422(admin, alert_id):
    assert patch(alert_id, "banana", admin).status_code == 422


def test_missing_alert_is_404(admin):
    assert patch(999999999, "closed", admin).status_code == 404