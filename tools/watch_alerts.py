import json
import sys

import requests
from websockets.sync.client import connect

WEB = "localhost:8001"
token = requests.post(f"http://{WEB}/auth/login",
                      json={"email": "admin@siem.local", "password": "admin123"}).json()["access_token"]

with connect(f"ws://{WEB}/ws/alerts") as ws:
    ws.send(json.dumps({"token": token}))
    print("connected:", ws.recv())
    print("waiting for alerts... (Ctrl+C to quit)")
    try:
        while True:
            a = json.loads(ws.recv())
            print(f"[{a['severity']}] {a['rule']} ip={a['ip']} :: {a['message']}")
    except KeyboardInterrupt:
        sys.exit(0)