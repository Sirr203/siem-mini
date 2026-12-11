import os
import time

import bcrypt
import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

JWT_SECRET = os.environ["JWT_SECRET"]  # missing value raises an error at startup
JWT_ALG = "HS256"
TOKEN_TTL = 3600  # 1 hour

bearer = HTTPBearer(auto_error=False)

# Dummy hash so that a nonexistent email still takes the same time to check as a real one
_DUMMY_HASH = bcrypt.hashpw(b"dummy", bcrypt.gensalt(rounds=6))


def verify_password(plain: str, hashed: str | None) -> bool:
    target = hashed.encode() if hashed else _DUMMY_HASH
    try:
        ok = bcrypt.checkpw(plain.encode(), target)
    except ValueError:
        return False
    return ok and hashed is not None


def create_token(user_id: int, email: str, role: str) -> str:
    now = int(time.time())
    payload = {"sub": str(user_id), "email": email, "role": role,
               "iat": now, "exp": now + TOKEN_TTL}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def get_current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if creds is None:
        raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    try:
        data = jwt.decode(creds.credentials, JWT_SECRET, algorithms=[JWT_ALG])
    except jwt.PyJWTError:
        raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    return {"id": int(data["sub"]), "email": data["email"], "role": data["role"]}


def require_admin(user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "Admin only")
    return user

def decode_token(token) -> dict:
    """Used for WebSocket. Raises ValueError if the token is invalid/expired."""
    try:
        data = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
        return {"id": int(data["sub"]), "email": data["email"], "role": data["role"]}
    except (jwt.PyJWTError, KeyError, ValueError, TypeError):
        raise ValueError("invalid token")