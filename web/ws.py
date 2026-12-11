import asyncio
import json
import os

import redis.asyncio as aioredis
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from auth import decode_token

router = APIRouter()

REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
CHANNEL = "alerts:new"
AUTH_TIMEOUT = 5  # seconds


@router.websocket("/ws/alerts")
async def ws_alerts(ws: WebSocket):
    await ws.accept()

    # The first message must be {"token": "<JWT>"}. Do not send the token in the URL
    # because URLs are often recorded in logs.
    try:
        first = await asyncio.wait_for(ws.receive_text(), timeout=AUTH_TIMEOUT)
        user = decode_token(json.loads(first).get("token"))
    except WebSocketDisconnect:
        return
    except (asyncio.TimeoutError, ValueError, AttributeError):
        await ws.close(code=1008)  # 1008 = policy violation
        return

    r = aioredis.Redis.from_url(REDIS_URL, decode_responses=True)
    pubsub = r.pubsub()
    await pubsub.subscribe(CHANNEL)
    await ws.send_json({"type": "ready", "user": user["email"]})

    async def forward():
        async for msg in pubsub.listen():
            if msg["type"] == "message":
                await ws.send_text(msg["data"])

    async def watch_client():
        while True:
            await ws.receive_text()  # raises WebSocketDisconnect when the client disconnects

    tasks = [asyncio.create_task(forward()), asyncio.create_task(watch_client())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await pubsub.unsubscribe(CHANNEL)
        await pubsub.aclose()
        await r.aclose()