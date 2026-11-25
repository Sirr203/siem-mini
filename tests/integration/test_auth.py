import os

import psycopg
import pytest
import requests

WEB = os.getenv("WEB_URL", "http://localhost:8001")
DB = os.getenv("DATABASE_URL", "postgresql://siem:siem_pass@localhost:5432/siem")


@pytest.fixture(scope="module", autouse=True)
def viewer_user():
    with psycopg.connect(DB, autocommit=True) as conn:
        conn.execute(
            """
            INSERT INTO users (email, password_hash, role)
            VALUES ('viewer@siem.local', crypt('viewer123', gen_salt('bf')), 'viewer')
            ON CONFLICT (email) DO NOTHING
            """
        )


def login(email, password):
    return requests.post(f"{WEB}/auth/login", json={"email": email, "password": password}, timeout=5)


def token_of(email, password):
    r = login(email, password)
    assert r.status_code == 200
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_admin_login_returns_token():
    r = login("admin@siem.local", "admin123")
    assert r.status_code == 200
    assert r.json()["token_type"] == "bearer"


def test_wrong_password_is_401():
    assert login("admin@siem.local", "sai-mat-khau").status_code == 401


def test_unknown_email_is_401_same_message():
    a = login("khong-co@siem.local", "x")
    b = login("admin@siem.local", "sai")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_me_requires_token():
    assert requests.get(f"{WEB}/auth/me", timeout=5).status_code == 401


def test_me_returns_user():
    r = requests.get(f"{WEB}/auth/me", headers=token_of("admin@siem.local", "admin123"), timeout=5)
    assert r.json()["email"] == "admin@siem.local"
    assert r.json()["role"] == "admin"


def test_garbage_token_is_401():
    r = requests.get(f"{WEB}/auth/me", headers={"Authorization": "Bearer abc.def.ghi"}, timeout=5)
    assert r.status_code == 401


def test_admin_can_access_admin_route():
    r = requests.get(f"{WEB}/admin/ping", headers=token_of("admin@siem.local", "admin123"), timeout=5)
    assert r.status_code == 200


def test_viewer_gets_403_on_admin_route():
    r = requests.get(f"{WEB}/admin/ping", headers=token_of("viewer@siem.local", "viewer123"), timeout=5)
    assert r.status_code == 403