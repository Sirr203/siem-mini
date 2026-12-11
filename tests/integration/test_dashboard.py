import os
from pathlib import Path

import requests

WEB = os.getenv("WEB_URL", "http://localhost:8001")
HTML = Path(__file__).resolve().parents[2] / "web" / "static" / "index.html"


def test_dashboard_is_served():
    r = requests.get(f"{WEB}/", timeout=5)
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "SIEM mini" in r.text


def test_dashboard_never_uses_innerhtml():
    # Log content is attacker-controlled: inserting it via innerHTML is an XSS vulnerability
    src = HTML.read_text(encoding="utf-8")
    assert "innerHTML" not in src
    assert "document.write" not in src

def test_dashboard_connects_websocket_safely():
    src = HTML.read_text(encoding="utf-8")
    assert "/ws/alerts" in src
    assert "innerHTML" not in src
    # The token must not appear in the WebSocket URL
    assert "?token=" not in src

def test_dashboard_has_ack_and_logs_features():
    src = HTML.read_text(encoding="utf-8")
    assert '"/alerts/"' in src or "/alerts/" in src   # PATCH /alerts/{id}
    assert "PATCH" in src
    assert "/logs?" in src
    assert "innerHTML" not in src
    assert "?token=" not in src