import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from auth import create_token, get_current_user, require_admin, verify_password, TOKEN_TTL

from db import pool
from rules import router as rules_router

from alerts import router as alerts_router
from logs import router as logs_router
from ws import router as ws_router

from pathlib import Path
from fastapi.responses import FileResponse

@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open()
    yield
    pool.close()


app = FastAPI(title="SIEM web", lifespan=lifespan)
app.include_router(rules_router)

app.include_router(alerts_router)
app.include_router(logs_router)
app.include_router(ws_router)
INDEX_HTML = Path(__file__).parent / "static" / "index.html"


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(INDEX_HTML, media_type="text/html")

class LoginIn(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


@app.get("/health")
def health():
    with pool.connection() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


@app.post("/auth/login")
def login(body: LoginIn):
    with pool.connection() as conn:
        row = conn.execute(
            "SELECT id, password_hash, role FROM users WHERE email = %s", (body.email,)
        ).fetchone()
    hashed = row[1] if row else None
    if not verify_password(body.password, hashed):
        # Use the same error message for "wrong email" and "wrong password"
        raise HTTPException(401, "Invalid email or password")
    token = create_token(row[0], body.email, row[2])
    return {"access_token": token, "token_type": "bearer", "expires_in": TOKEN_TTL}


@app.get("/auth/me")
def me(user: dict = Depends(get_current_user)):
    return user


@app.get("/admin/ping")
def admin_ping(user: dict = Depends(require_admin)):
    return {"ok": True, "admin": user["email"]}