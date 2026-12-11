import os
import random
import time
import uuid

import psycopg
import pytest
import requests

WEB = os.getenv("WEB_URL", "http://localhost:8001")
API = os.getenv("API_URL", "http://localhost:8000")
DB = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")


@pytest.fixture(scope="module")
def db():
    with psycopg.connect(DB, autocommit=True) as conn:
        conn.execute(
            """
            INSERT INTO users (email, password_hash, role)
            VALUES ('viewer@siem.local', crypt('viewer123', gen_salt('bf')), 'viewer')
            ON CONFLICT (email) DO NOTHING
            """
        )
        yield conn


def headers(email, password):
    r = requests.post(f"{WEB}/auth/login", json={"email": email, "password": password}, timeout=5)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def admin(db):
    return headers("admin@siem.local", "admin123")


@pytest.fixture(scope="module")
def viewer(db):
    return headers("viewer@siem.local", "viewer123")


def new_rule(**over):
    body = {"name": f"test-{uuid.uuid4().hex[:8]}", "pattern": "zzmarker", "severity": "LOW"}
    body.update(over)
    return body


def test_no_token_is_401():
    assert requests.get(f"{WEB}/rules", timeout=5).status_code == 401


def test_viewer_can_list_rules(viewer):
    r = requests.get(f"{WEB}/rules", headers=viewer, timeout=5)
    assert r.status_code == 200
    assert len(r.json()) >= 4


def test_viewer_cannot_write(viewer):
    assert requests.post(f"{WEB}/rules", json=new_rule(), headers=viewer, timeout=5).status_code == 403
    assert requests.put(f"{WEB}/rules/1", json=new_rule(), headers=viewer, timeout=5).status_code == 403
    assert requests.delete(f"{WEB}/rules/1", headers=viewer, timeout=5).status_code == 403


def test_admin_crud_cycle(admin):
    r = requests.post(f"{WEB}/rules", json=new_rule(), headers=admin, timeout=5)
    assert r.status_code == 201
    rule = r.json()
    rid = rule["id"]

    got = requests.get(f"{WEB}/rules/{rid}", headers=admin, timeout=5)
    assert got.json()["name"] == rule["name"]

    upd = requests.put(f"{WEB}/rules/{rid}",
                       json=new_rule(name=rule["name"], severity="HIGH", enabled=False),
                       headers=admin, timeout=5)
    assert upd.status_code == 200
    assert upd.json()["severity"] == "HIGH"
    assert upd.json()["enabled"] is False

    assert requests.delete(f"{WEB}/rules/{rid}", headers=admin, timeout=5).status_code == 204
    assert requests.get(f"{WEB}/rules/{rid}", headers=admin, timeout=5).status_code == 404


def test_invalid_regex_is_422(admin):
    r = requests.post(f"{WEB}/rules", json=new_rule(pattern="(unclosed"), headers=admin, timeout=5)
    assert r.status_code == 422


def test_pattern_matching_everything_is_422(admin):
    r = requests.post(f"{WEB}/rules", json=new_rule(pattern=".*"), headers=admin, timeout=5)
    assert r.status_code == 422


def test_invalid_severity_is_422(admin):
    r = requests.post(f"{WEB}/rules", json=new_rule(severity="BANANA"), headers=admin, timeout=5)
    assert r.status_code == 422


def test_threshold_without_window_is_422(admin):
    r = requests.post(f"{WEB}/rules", json=new_rule(threshold=5, window_seconds=0),
                      headers=admin, timeout=5)
    assert r.status_code == 422


def test_duplicate_name_is_409(admin):
    body = new_rule()
    first = requests.post(f"{WEB}/rules", json=body, headers=admin, timeout=5)
    assert first.status_code == 201
    second = requests.post(f"{WEB}/rules", json=body, headers=admin, timeout=5)
    assert second.status_code == 409
    requests.delete(f"{WEB}/rules/{first.json()['id']}", headers=admin, timeout=5)


def test_missing_rule_is_404(admin):
    assert requests.get(f"{WEB}/rules/999999", headers=admin, timeout=5).status_code == 404


def test_new_rule_takes_effect_in_engine_without_restart(admin, db):
    marker = f"zz{uuid.uuid4().hex[:10]}"
    r = requests.post(f"{WEB}/rules", json=new_rule(pattern=marker, severity="MEDIUM"),
                      headers=admin, timeout=5)
    assert r.status_code == 201
    rid = r.json()["id"]

    time.sleep(11)  # worker reloads rules every 10 seconds

    ip = f"10.{random.randint(100, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    requests.post(f"{API}/ingest",
                  json={"source": "demo-app", "ip": ip, "message": f"hello {marker}"}, timeout=5)

    deadline = time.time() + 10
    count = 0
    while time.time() < deadline and count == 0:
        count = db.execute("SELECT count(*) FROM alerts WHERE rule_id = %s", (rid,)).fetchone()[0]
        time.sleep(0.3)
    assert count == 1

    # A rule that already has alerts must not be deleted
    assert requests.delete(f"{WEB}/rules/{rid}", headers=admin, timeout=5).status_code == 409

    # Cleanup: delete the test alert, then delete the rule
    db.execute("DELETE FROM alerts WHERE rule_id = %s", (rid,))
    assert requests.delete(f"{WEB}/rules/{rid}", headers=admin, timeout=5).status_code == 204