import asyncio
import contextlib
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api import alerts, auth, health, analytics, pcap, reports, reputation
from config import settings
from database import init_db
from eve_tailer import tail_eve_json

log = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("Starting NetShield backend")
    await init_db()
    # One background task reads Suricata's eve.json. Run a SINGLE uvicorn worker,
    # otherwise every worker would tail the file and store each alert twice.
    task = asyncio.create_task(tail_eve_json(), name="eve_tailer")
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task
        log.info("Backend shutdown")


app = FastAPI(title="NetShield API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(health.router,  tags=["health"])
app.include_router(auth.router,    prefix="/api/auth",   tags=["auth"])
app.include_router(alerts.router,  prefix="/api/alerts", tags=["alerts"])
app.include_router(analytics.router, prefix="/api/analytics", tags=["analytics"])
app.include_router(pcap.router, prefix="/api/pcap", tags=["pcap"])
app.include_router(reports.router, prefix="/api/reports", tags=["reports"])
app.include_router(reputation.router, prefix="/api/reputation", tags=["reputation"])
