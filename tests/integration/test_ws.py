import json
import os
import random
import time

import pytest
import requests
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect

WEB = os.getenv("WEB_URL", "http://localhost:8001")
API = os.getenv("API_URL", "http://localhost:8000")
WS = WEB.replace("http", "ws", 1) + "/ws/alerts"


@pytest.fixture(scope="module")
def token():
    r = requests.post(f"{WEB}/auth/login",
                      json={"email": "admin@siem.local", "password": "admin123"}, timeout=5)
    return r.json()["access_token"]


def rand_ip():
    return f"10.{random.randint(100, 250)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def open_ws(token):
    ws = connect(WS)
    ws.send(json.dumps({"token": token}))
    assert json.loads(ws.recv(timeout=5))["type"] == "ready"
    return ws


def test_valid_token_receives_new_alert(token):
    ip = rand_ip()
    with open_ws(token) as ws:
        requests.post(f"{API}/ingest", json={
            "source": "nginx-main", "ip": ip, "message": "GET /../etc/passwd 200"}, timeout=5)
        deadline = time.time() + 10
        while time.time() < deadline:
            event = json.loads(ws.recv(timeout=10))
            if event["ip"] == ip:  # bỏ qua alert của test khác
                assert event["type"] == "alert"
                assert event["rule"] == "Path traversal"
                assert event["severity"] == "CRITICAL"
                assert event["status"] == "open"
                return
        pytest.fail("không nhận được alert qua WebSocket")


def test_normal_log_pushes_nothing(token):
    ip = rand_ip()
    with open_ws(token) as ws:
        requests.post(f"{API}/ingest", json={
            "source": "demo-app", "ip": ip, "message": "user opened homepage"}, timeout=5)
        deadline = time.time() + 2
        while time.time() < deadline:
            try:
                event = json.loads(ws.recv(timeout=max(0.1, deadline - time.time())))
            except TimeoutError:
                return
            assert event["ip"] != ip


def test_bad_token_is_closed():
    with connect(WS) as ws:
        ws.send(json.dumps({"token": "abc.def.ghi"}))
        with pytest.raises(ConnectionClosed) as e:
            ws.recv(timeout=5)
        assert e.value.rcvd.code == 1008


def test_garbage_first_message_is_closed():
    with connect(WS) as ws:
        ws.send("khong-phai-json")
        with pytest.raises(ConnectionClosed) as e:
            ws.recv(timeout=5)
        assert e.value.rcvd.code == 1008