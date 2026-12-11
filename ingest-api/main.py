import logging
import os
from contextlib import asynccontextmanager
from typing import Optional

import redis
from fastapi import FastAPI, HTTPException
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field, IPvAnyAddress

logger = logging.getLogger("ingest")

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://siem:siem_pass@localhost:5432/siem",
)
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
QUEUE_NAME = "logs:queue"

pool = ConnectionPool(DATABASE_URL, open=False)
rds = redis.Redis.from_url(REDIS_URL, decode_responses=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open()
    yield
    pool.close()


app = FastAPI(title="SIEM ingest-api", lifespan=lifespan)


class LogIn(BaseModel):
    source: str = Field(min_length=1, max_length=100)
    ip: Optional[IPvAnyAddress] = None
    message: str = Field(min_length=1, max_length=10000)
    raw: Optional[str] = Field(default=None, max_length=20000)


@app.get("/health")
def health():
    with pool.connection() as conn:
        conn.execute("SELECT 1")
    rds.ping()
    return {"status": "ok"}


@app.post("/ingest", status_code=201)
def ingest(log: LogIn):
    with pool.connection() as conn:
        row = conn.execute(
            "SELECT id FROM sources WHERE name = %s", (log.source,)
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail=f"Unknown source: {log.source}")

        new = conn.execute(
            """
            INSERT INTO raw_logs (source_id, ip, message, raw)
            VALUES (%s, %s::inet, %s, %s)
            RETURNING id, created_at
            """,
            (row[0], str(log.ip) if log.ip else None, log.message, log.raw),
        ).fetchone()
    # Leaving the "with" block means the DB transaction has committed; only now
    # push to the queue so the worker never reads an id that does not exist yet.

    queued = True
    try:
        rds.lpush(QUEUE_NAME, new[0])
    except redis.RedisError:
        queued = False
        logger.exception("Could not push log %s to queue", new[0])

    return {"id": new[0], "created_at": new[1], "queued": queued}