import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from psycopg import errors
from pydantic import BaseModel, Field, field_validator, model_validator

from auth import get_current_user, require_admin
from db import pool

router = APIRouter(prefix="/rules", tags=["rules"])

COLS = "id, name, pattern, severity, enabled, threshold, window_seconds"


class RuleIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    pattern: str = Field(min_length=1, max_length=1000)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    enabled: bool = True
    threshold: int = Field(default=1, ge=1, le=100000)
    window_seconds: int = Field(default=0, ge=0, le=86400)

    @field_validator("pattern")
    @classmethod
    def pattern_must_be_valid_regex(cls, v: str) -> str:
        try:
            compiled = re.compile(v)  # the worker uses this exact engine, so validate with it
        except re.error as e:
            raise ValueError(f"invalid regex: {e}")
        if compiled.search(""):
            raise ValueError("pattern matches empty text, it would match every log")
        return v

    @model_validator(mode="after")
    def threshold_needs_window(self):
        if self.threshold > 1 and self.window_seconds < 1:
            raise ValueError("window_seconds must be >= 1 when threshold > 1")
        return self


def to_dict(row):
    keys = ["id", "name", "pattern", "severity", "enabled", "threshold", "window_seconds"]
    return dict(zip(keys, row))


@router.get("")
def list_rules(user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        rows = conn.execute(f"SELECT {COLS} FROM rules ORDER BY id").fetchall()
    return [to_dict(r) for r in rows]


@router.get("/{rule_id}")
def get_rule(rule_id: int, user: dict = Depends(get_current_user)):
    with pool.connection() as conn:
        row = conn.execute(f"SELECT {COLS} FROM rules WHERE id = %s", (rule_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Rule not found")
    return to_dict(row)


@router.post("", status_code=201)
def create_rule(body: RuleIn, user: dict = Depends(require_admin)):
    try:
        with pool.connection() as conn:
            row = conn.execute(
                f"""
                INSERT INTO rules (name, pattern, severity, enabled, threshold, window_seconds)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING {COLS}
                """,
                (body.name, body.pattern, body.severity, body.enabled,
                 body.threshold, body.window_seconds),
            ).fetchone()
    except errors.UniqueViolation:
        raise HTTPException(409, "A rule with this name already exists")
    return to_dict(row)


@router.put("/{rule_id}")
def update_rule(rule_id: int, body: RuleIn, user: dict = Depends(require_admin)):
    try:
        with pool.connection() as conn:
            row = conn.execute(
                f"""
                UPDATE rules
                SET name = %s, pattern = %s, severity = %s, enabled = %s,
                    threshold = %s, window_seconds = %s
                WHERE id = %s
                RETURNING {COLS}
                """,
                (body.name, body.pattern, body.severity, body.enabled,
                 body.threshold, body.window_seconds, rule_id),
            ).fetchone()
    except errors.UniqueViolation:
        raise HTTPException(409, "A rule with this name already exists")
    if row is None:
        raise HTTPException(404, "Rule not found")
    return to_dict(row)


@router.delete("/{rule_id}", status_code=204)
def delete_rule(rule_id: int, user: dict = Depends(require_admin)):
    try:
        with pool.connection() as conn:
            cur = conn.execute("DELETE FROM rules WHERE id = %s", (rule_id,))
            deleted = cur.rowcount
    except errors.ForeignKeyViolation:
        raise HTTPException(409, "Rule has alerts, disable it instead of deleting")
    if deleted == 0:
        raise HTTPException(404, "Rule not found")
    return Response(status_code=204)