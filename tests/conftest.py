import asyncio
import os
import sys

import pytest

# Backend modules use flat imports (`from config import settings`).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))

# Valid random-looking secret + in-memory SQLite, set BEFORE the app modules import.
os.environ.setdefault("SECRET_KEY", "9f2c1a7e5b3d48c6a0e1f7b2d9c4a8e3b6d5f10a2c7e9b4d8a3f6c1e0b5d7a92")
os.environ["POSTGRES_DSN"] = "sqlite+aiosqlite://"


@pytest.fixture()
def session_factory(monkeypatch):
    """Fresh in-memory database with the real tables, wired into the app."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import StaticPool
    import database
    import models, eve_tailer  # noqa: F401  (register tables / patch targets)

    engine = create_async_engine("sqlite+aiosqlite://", poolclass=StaticPool,
                                 connect_args={"check_same_thread": False})
    Session = async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "AsyncSessionLocal", Session)
    monkeypatch.setattr(eve_tailer, "AsyncSessionLocal", Session)

    async def create():
        async with engine.begin() as conn:
            await conn.run_sync(database.Base.metadata.create_all)
    asyncio.run(create())
    return Session


@pytest.fixture()
def client(session_factory):
    """TestClient for the auth + alerts routers, with three users already created."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import api.auth as auth
    from api import alerts
    import database, models

    auth._attempts.clear()

    async def seed():
        async with session_factory() as db:
            db.add_all([
                models.User(username="admin", hashed_password=auth.hash_password("correct-horse-1"), role="admin"),
                models.User(username="analyst", hashed_password=auth.hash_password("correct-horse-2"), role="analyst"),
                models.User(username="gone", hashed_password=auth.hash_password("correct-horse-3"),
                            role="analyst", is_active=False),
            ])
            await db.commit()
    asyncio.run(seed())

    async def _db():
        async with session_factory() as s:
            yield s

    app = FastAPI()
    app.include_router(auth.router, prefix="/api/auth")
    app.include_router(alerts.router, prefix="/api/alerts")

    from fastapi import Depends

    @app.get("/admin-only")
    async def admin_only(user=Depends(auth.require_admin)):
        return {"ok": True}

    app.dependency_overrides[database.get_db] = _db
    return TestClient(app)


@pytest.fixture()
def token(client):
    r = client.post("/api/auth/token", data={"username": "analyst", "password": "correct-horse-2"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
