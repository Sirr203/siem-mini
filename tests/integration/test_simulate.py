import os
import sys
import time
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import simulate  # noqa: E402

WEB = os.getenv("WEB_URL", "http://localhost:8001")
API = os.getenv("API_URL", "http://localhost:8000")


@pytest.fixture(scope="module")
def admin():
    r = requests.post(f"{WEB}/auth/login",
                      json={"email": "admin@siem.local", "password": "admin123"}, timeout=5)
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def alert_rules(admin, ip):
    r = requests.get(f"{WEB}/alerts", params={"ip": ip}, headers=admin, timeout=5)
    return {i["rule"] for i in r.json()["items"]}


@pytest.mark.parametrize("name", list(simulate.ATTACKS))
def test_each_attack_produces_expected_alert(admin, name):
    ip, rule = simulate.run_wave(API, name, 0)
    deadline = time.time() + 10
    while time.time() < deadline:
        if rule in alert_rules(admin, ip):
            return
        time.sleep(0.3)
    pytest.fail(f"scenario {name} did not produce alert '{rule}'")


def test_normal_traffic_produces_no_alert(admin):
    ip, rule = simulate.run_wave(API, "normal", 0)
    assert rule is None
    time.sleep(3)
    assert alert_rules(admin, ip) == set()