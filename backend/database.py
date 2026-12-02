from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy import select
from config import settings
from typing import AsyncGenerator

engine = create_async_engine(
    settings.postgres_dsn, echo=False, pool_size=10, max_overflow=20, pool_pre_ping=True,
)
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
    from models import NetworkEventModel, User  # noqa
    from api.subscribe import Subscription       # noqa
    from passlib.context import CryptContext
    import structlog
    log = structlog.get_logger()

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all, checkfirst=True)

    # Seed default admin user if not already present
    pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
    async with AsyncSessionLocal() as db:
        try:
            result = await db.execute(select(User).where(User.username == "admin"))
            existing = result.scalar_one_or_none()
            if not existing:
                admin = User(
                    username="admin",
                    hashed_password=pwd_context.hash("admin123"),
                    role="admin",
                    is_active=True,
                )
                db.add(admin)
                await db.commit()
                log.info("database.admin_seeded", username="admin",
                         message="Default admin created — login with admin / admin123")
            else:
                log.info("database.admin_exists", username="admin")
        except Exception as e:
            await db.rollback()
            log.warning("database.seed_skipped", reason=str(e))
