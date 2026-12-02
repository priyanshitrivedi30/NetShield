"""
dispatcher.py — Event dispatcher + threshold notifier.
Reads scored events from Redis, checks thresholds, fires email + desktop push.
"""
from __future__ import annotations
import asyncio, os, orjson, structlog
import redis.asyncio as aioredis
import httpx

log = structlog.get_logger()
REDIS_URL       = os.getenv("REDIS_URL", "redis://redis:6379/0")
SCORED_STREAM   = "nids:scored:stream"
LIVE_CHANNEL    = "nids:live"
CONSUMER_GROUP  = "dispatcher"
SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


async def _load_subs():
    from database import AsyncSessionLocal
    from sqlalchemy import text
    try:
        async with AsyncSessionLocal() as db:
            r = await db.execute(text(
                "SELECT id,name,webhook_url,min_severity,event_types,sources "
                "FROM subscriptions WHERE enabled=TRUE"
            ))
            return r.mappings().all()
    except:
        return []


def _matches(sub, event):
    if SEV_ORDER.get(event.get("severity", "low"), 0) < SEV_ORDER.get(sub.get("min_severity", "low"), 0):
        return False
    et = sub.get("event_types") or []
    if et and event.get("event_type") not in et:
        return False
    src = sub.get("sources") or []
    if src and event.get("source") not in src:
        return False
    return True


async def _webhook(sub, event):
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            await c.post(sub["webhook_url"], json={
                "nids_alert": True,
                "event_id":   event.get("id"),
                "severity":   event.get("severity"),
                "src_ip":     event.get("src_ip"),
            })
    except:
        pass


async def run_dispatcher():
    redis = await aioredis.from_url(REDIS_URL, decode_responses=True)

    try:
        # Problem 12: use id="0" so if the group already exists we replay any
        # unacknowledged messages. On first create, "0" starts from beginning
        # which is fine since the stream is bounded by STREAM_MAX_LEN.
        await redis.xgroup_create(SCORED_STREAM, CONSUMER_GROUP, id="0", mkstream=True)
    except Exception:
        # Group already exists — keep consuming from where we left off.
        pass

    # Import notifier lazily to avoid circular imports
    from api.notifier import process_event

    log.info("dispatcher.started", stream=SCORED_STREAM)

    while True:
        try:
            entries = await redis.xreadgroup(
                CONSUMER_GROUP, "d1",
                {SCORED_STREAM: ">"},
                count=50, block=1000,
            )

            if not entries:
                continue

            subs = await _load_subs()

            for _, msgs in entries:
                for mid, fields in msgs:
                    try:
                        event = orjson.loads(fields["data"])

                        # 1. Check thresholds → email + desktop push
                        # eve_tailer now publishes directly to nids:live pubsub,
                        # so we don't duplicate that publish here.
                        await process_event(event, redis)

                        # 2. Webhook subscriptions
                        tasks = [_webhook(s, event) for s in subs if _matches(s, event)]
                        if tasks:
                            await asyncio.gather(*tasks, return_exceptions=True)

                        await redis.xack(SCORED_STREAM, CONSUMER_GROUP, mid)

                    except Exception as e:
                        log.error("dispatcher.event_error", error=str(e))

        except Exception as e:
            log.error("dispatcher.loop_error", error=str(e))
            await asyncio.sleep(5)