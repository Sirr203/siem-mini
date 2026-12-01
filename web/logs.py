from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import IPvAnyAddress

from auth import get_current_user
from db import pool

router = APIRouter(prefix="/logs", tags=["logs"])

LIST_KEYS = ["id", "source", "ip", "message", "created_at"]
DETAIL_KEYS = ["id", "source", "ip", "message", "raw", "created_at"]


def escape_like(s: str) -> str:
    # Để %, _ người dùng gõ vào được hiểu là ký tự thường, không phải ký tự đại diện
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("")
def list_logs(
    q: Optional[str] = Query(None, min_length=1, max_length=200),
    source: Optional[str] = Query(None, max_length=100),
    ip: Optional[IPvAnyAddress] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: dict = Depends(get_current_user),
):
    if since and until and since > until:
        raise HTTPException(422, "since must be earlier than until")

    where, params = [], []
    if q:
        where.append("l.message ILIKE %s"); params.append(f"%{escape_like(q)}%")
    if source:
        where.append("s.name = %s"); params.append(source)
    if ip:
        where.append("l.ip = %s::inet"); params.append(str(ip))
    if since:
        where.append("l.created_at >= %s"); params.append(since)
    if until:
        where.append("l.created_at <= %s"); params.append(until)
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    with pool.connection() as conn:
        total = conn.execute(
            f"SELECT count(*) FROM raw_logs l JOIN sources s ON s.id = l.source_id {clause}",
            params,
        ).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT l.id, s.name, host(l.ip), l.message, l.created_at
            FROM raw_logs l JOIN sources s ON s.id = l.source_id
            {clause}
            ORDER BY l.created_at DESC, l.id DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        ).fetchall()

    return {"total": total, "limit": limit, "offset": offset,
            "items": [dict(zip(LIST_KEYS, r)) for r in rows]}


@router.get("/{log_id}")
def get_log(log_id: int, user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        row = conn.execute(
            """
            SELECT l.id, s.name, host(l.ip), l.message, l.raw, l.created_at
            FROM raw_logs l JOIN sources s ON s.id = l.source_id
            WHERE l.id = %s
            """,
            (log_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Log not found")
    return dict(zip(DETAIL_KEYS, row))