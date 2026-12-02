import asyncio
import sys
from contextlib import asynccontextmanager
import structlog
import redis.asyncio as aioredis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from config import settings
from database import init_db
from api import alerts, events, health, auth, pcap_upload, subscribe, scan, notifications, anomaly_status
from api.dispatcher import run_dispatcher
from eve_tailer import tail_eve_json

log = structlog.get_logger()

if not settings.secret_key:
    log.error("SECRET_KEY is not set in .env — refusing to start")
    sys.exit(1)


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("Starting NetShield backend")
    await init_db()
    app.state.redis = await aioredis.from_url(settings.redis_url, decode_responses=True)
    asyncio.create_task(run_dispatcher())
    asyncio.create_task(tail_eve_json())
    yield
    await app.state.redis.aclose()
    log.info("Backend shutdown")


app = FastAPI(title="NetShield API", version="3.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost", "http://localhost:3000", "http://127.0.0.1"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router,          tags=["health"])
app.include_router(auth.router,            prefix="/api/auth",          tags=["auth"])
app.include_router(alerts.router,          prefix="/api/alerts",        tags=["alerts"])
app.include_router(events.router,          prefix="/api/events",        tags=["events"])
app.include_router(pcap_upload.router,     prefix="/api/pcap",          tags=["pcap"])
app.include_router(subscribe.router,       prefix="/api/subscriptions", tags=["subscriptions"])
app.include_router(scan.router,            prefix="/api/scan",          tags=["scan"])
app.include_router(notifications.router,   prefix="/api/notifications", tags=["notifications"])
app.include_router(anomaly_status.router,  prefix="/api/anomaly",       tags=["anomaly"])
