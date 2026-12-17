from typing import AsyncGenerator

import structlog
from sqlalchemy import func, select, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

from config import settings

log = structlog.get_logger()

_engine_kwargs = {"echo": False, "pool_pre_ping": True}
if not settings.postgres_dsn.startswith("sqlite"):   # SQLite is only used by the tests
    _engine_kwargs.update(pool_size=5, max_overflow=10)

engine = create_async_engine(settings.postgres_dsn, **_engine_kwargs)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def init_db():
    """Create tables. No user is created automatically — run:
        docker compose exec backend python -m scripts.create_admin
    """
    from models import NetworkEventModel, User  # noqa: F401

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, checkfirst=True)
        # Small in-place migration for existing installs; create_all does not add columns.
        def migrate_status(sync_conn):
            columns = {column["name"] for column in inspect(sync_conn).get_columns("network_events")}
            if "status" not in columns:
                sync_conn.execute(text("ALTER TABLE network_events ADD COLUMN status VARCHAR(24) NOT NULL DEFAULT 'new'"))
                sync_conn.execute(text("UPDATE network_events SET status = CASE WHEN acknowledged THEN 'investigating' ELSE 'new' END"))
        await conn.run_sync(migrate_status)

    async with AsyncSessionLocal() as db:
        count = (await db.execute(select(func.count()).select_from(User))).scalar_one()
    if count == 0:
        log.warning("database.no_users",
                    hint="Create the first admin: docker compose exec backend python -m scripts.create_admin")
