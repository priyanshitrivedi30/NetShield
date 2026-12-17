from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text
import structlog

from database import AsyncSessionLocal

router = APIRouter()
log = structlog.get_logger()


@router.get("/health")
async def health():
    """Public probe: ok / unavailable only — never internal error text."""
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
        return {"status": "ok"}
    except Exception as e:
        log.error("health.postgres_failed", error=str(e))
        return JSONResponse(status_code=503, content={"status": "unavailable"})
