import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Callable

import bcrypt
import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import settings
from database import get_db
from models import User

log = structlog.get_logger()
router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/token")

# Pre-computed hash so a login for an unknown user costs the same as a real one
# (prevents username enumeration by timing).
_DUMMY_HASH = bcrypt.hashpw(b"netshield-dummy-password", bcrypt.gensalt()).decode()


class Token(BaseModel):
    access_token: str
    token_type: str


# ── Password helpers ──────────────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


# ── Tokens ────────────────────────────────────────────────────────────────────

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    to_encode["exp"] = datetime.now(timezone.utc) + timedelta(minutes=settings.access_token_expire_minutes)
    return jwt.encode(to_encode, settings.secret_key, algorithm=settings.algorithm)


def decode_token(token: str) -> str | None:
    """Return the username from a valid, unexpired token, else None."""
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
    except JWTError:
        return None
    return payload.get("sub") or None


async def get_active_user(db: AsyncSession, username: str) -> User | None:
    user = (await db.execute(select(User).where(User.username == username))).scalar_one_or_none()
    if user is None or not user.is_active:
        return None
    return user


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    exc = HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Could not validate credentials",
                        headers={"WWW-Authenticate": "Bearer"})
    username = decode_token(token)
    if not username:
        raise exc
    user = await get_active_user(db, username)
    if user is None:
        raise exc
    return user


def require_role(*roles: str) -> Callable:
    """Dependency factory: `Depends(require_role("admin"))`."""
    async def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user
    return _checker


require_admin = require_role("admin")


# ── Login rate limiting (in-memory; the backend runs a single worker) ─────────

_attempts: dict[str, deque] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    # nginx sets X-Real-IP; the backend port is not published to the host.
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")


def _rate_key(request: Request, username: str) -> str:
    return f"{_client_ip(request)}|{username.lower()}"


def _check_rate_limit(key: str) -> None:
    now = time.monotonic()
    window = settings.login_window_seconds
    q = _attempts[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= settings.login_max_attempts:
        retry = max(1, int(window - (now - q[0])))
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many failed login attempts. Try again later.",
                            headers={"Retry-After": str(retry)})


def _record_failure(key: str) -> None:
    _attempts[key].append(time.monotonic())


@router.post("/token", response_model=Token)
async def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: AsyncSession = Depends(get_db),
):
    key = _rate_key(request, form_data.username)
    _check_rate_limit(key)

    user = (await db.execute(select(User).where(User.username == form_data.username))).scalar_one_or_none()
    valid = verify_password(form_data.password, user.hashed_password if user else _DUMMY_HASH)
    if not user or not valid or not user.is_active:
        _record_failure(key)
        log.warning("auth.login_failed", client=_client_ip(request))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Incorrect username or password")

    _attempts.pop(key, None)
    return Token(access_token=create_access_token({"sub": user.username, "role": user.role}),
                 token_type="bearer")
