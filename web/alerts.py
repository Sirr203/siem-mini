from datetime import datetime
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, IPvAnyAddress

from auth import get_current_user, require_admin
from db import pool

router = APIRouter(prefix="/alerts", tags=["alerts"])

KEYS = ["id", "rule_id", "rule", "log_id", "ip", "severity", "status", "created_at", "message"]


@router.get("")
def list_alerts(
    severity: Optional[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]] = None,
    status: Optional[Literal["open", "acknowledged", "closed"]] = None,
    rule_id: Optional[int] = None,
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
    if severity:
        where.append("a.severity = %s"); params.append(severity)
    if status:
        where.append("a.status = %s"); params.append(status)
    if rule_id is not None:
        where.append("a.rule_id = %s"); params.append(rule_id)
    if ip:
        where.append("a.ip = %s::inet"); params.append(str(ip))
    if since:
        where.append("a.created_at >= %s"); params.append(since)
    if until:
        where.append("a.created_at <= %s"); params.append(until)
    clause = ("WHERE " + " AND ".join(where)) if where else ""

    with pool.connection() as conn:
        total = conn.execute(f"SELECT count(*) FROM alerts a {clause}", params).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT a.id, a.rule_id, r.name, a.log_id, host(a.ip), a.severity,
                   a.status, a.created_at, l.message
            FROM alerts a
            JOIN rules r ON r.id = a.rule_id
            LEFT JOIN raw_logs l ON l.id = a.log_id
            {clause}
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT %s OFFSET %s
            """,
            params + [limit, offset],
        ).fetchall()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [dict(zip(KEYS, r)) for r in rows],
    }

class StatusIn(BaseModel):
    status: Literal["open", "acknowledged", "closed"]


@router.patch("/{alert_id}")
def update_alert_status(alert_id: int, body: StatusIn, user: dict = Depends(require_admin)):
    with pool.connection() as conn:
        row = conn.execute(
            "UPDATE alerts SET status = %s WHERE id = %s RETURNING id, status",
            (body.status, alert_id),
        ).fetchone()
    if row is None:
        raise HTTPException(404, "Alert not found")
    return {"id": row[0], "status": row[1]}