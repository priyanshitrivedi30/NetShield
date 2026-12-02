from fastapi import APIRouter
from sqlalchemy import text
from database import AsyncSessionLocal
import redis.asyncio as aioredis
import os

router = APIRouter()

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")


@router.get("/health")
async def health():
    checks = {}

    # Redis — use a fresh connection so stale app.state connections don't give false errors
    try:
        r = await aioredis.from_url(REDIS_URL, decode_responses=True)
        await r.ping()
        await r.aclose()
        checks["redis"] = "ok"
    except Exception as e:
        checks["redis"] = f"error: {e}"

    # Postgres
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
        checks["postgres"] = "ok"
    except Exception as e:
        checks["postgres"] = f"error: {e}"

    status = "ok" if all(v == "ok" for v in checks.values()) else "degraded"
    return {"status": status, "checks": checks}