"""Login, tokens, roles, rate limiting and secret validation."""
from datetime import datetime, timedelta, timezone

import pytest
from jose import jwt
from pydantic import ValidationError

from config import Settings, settings


@pytest.mark.parametrize("bad", ["", "short", "change-me-" + "x" * 40, "a" * 31,
                                 "your_secret_key_here_" + "0" * 20])
def test_weak_secrets_rejected(bad):
    with pytest.raises(ValidationError):
        Settings(secret_key=bad)


def test_strong_secret_accepted():
    assert Settings(secret_key="9f2c1a7e5b3d48c6a0e1f7b2d9c4a8e3b6d5f10a2c7e9b4d8a3f6c1e0b5d7a92")


def _login(client, user, pw):
    return client.post("/api/auth/token", data={"username": user, "password": pw})


def test_login_success_and_token_works(client):
    token = _login(client, "admin", "correct-horse-1").json()["access_token"]
    assert client.get("/admin-only", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_wrong_password_and_unknown_user_look_identical(client):
    a, b = _login(client, "admin", "nope"), _login(client, "nobody", "nope")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


def test_inactive_user_cannot_login(client):
    assert _login(client, "gone", "correct-horse-3").status_code == 401


def test_inactive_user_with_valid_token_rejected(client):
    import api.auth as auth
    token = auth.create_access_token({"sub": "gone", "role": "analyst"})
    assert client.get("/admin-only", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_analyst_forbidden_on_admin_route(client, token):
    assert client.get("/admin-only", headers=token).status_code == 403


def test_garbage_and_expired_tokens_rejected(client):
    assert client.get("/admin-only", headers={"Authorization": "Bearer abc.def.ghi"}).status_code == 401
    expired = jwt.encode({"sub": "admin", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)},
                         settings.secret_key, algorithm=settings.algorithm)
    assert client.get("/admin-only", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_login_rate_limited_after_repeated_failures(client):
    for _ in range(settings.login_max_attempts):
        assert _login(client, "admin", "wrong").status_code == 401
    r = _login(client, "admin", "correct-horse-1")      # even the right password is blocked now
    assert r.status_code == 429 and "Retry-After" in r.headers
