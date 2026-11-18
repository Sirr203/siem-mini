import os
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException
from psycopg_pool import ConnectionPool
from pydantic import BaseModel, Field, IPvAnyAddress

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://siem:siem_pass@localhost:5432/siem",
)

pool = ConnectionPool(DATABASE_URL, open=False)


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
    return {"id": new[0], "created_at": new[1]}