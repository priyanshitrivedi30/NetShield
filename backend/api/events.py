"""
events.py — WebSocket live event stream.
Streams both live network events and desktop push notifications to the React dashboard.

Authentication: client sends {"type": "auth", "token": "<jwt>"} as the first message
after connecting (token is NOT passed as a URL query param to avoid log exposure).
"""
import asyncio
import orjson
from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
import redis.asyncio as aioredis
import structlog
from jose import JWTError, jwt

log = structlog.get_logger()
router = APIRouter()

REDIS_URL       = "redis://redis:6379/0"
LIVE_CHANNEL    = "nids:live"
DESKTOP_CHANNEL = "nids:desktop:push"
AUTH_TIMEOUT    = 10  # seconds to wait for auth message before closing


def _verify_token(token: str) -> bool:
    """Return True if the JWT is valid (signature + expiry check)."""
    try:
        from config import settings
        jwt.decode(token, settings.secret_key, algorithms=[settings.algorithm])
        return True
    except JWTError:
        return False


@router.websocket("/ws")
async def event_stream(websocket: WebSocket):
    await websocket.accept()

    # ── Step 1: wait for auth message ──────────────────────────────────────────
    try:
        raw = await asyncio.wait_for(websocket.receive_text(), timeout=AUTH_TIMEOUT)
        msg = orjson.loads(raw)
        if msg.get("type") != "auth" or not _verify_token(msg.get("token", "")):
            await websocket.close(code=4001, reason="Unauthorized")
            log.warning("websocket.auth_failed", client=str(websocket.client))
            return
    except (asyncio.TimeoutError, Exception):
        await websocket.close(code=4001, reason="Auth timeout")
        return

    log.info("websocket.authenticated", client=str(websocket.client))

    # ── Step 2: stream events ───────────────────────────────────────────────────
    redis = await aioredis.from_url(REDIS_URL, decode_responses=True)
    pubsub = redis.pubsub()
    await pubsub.subscribe(LIVE_CHANNEL, DESKTOP_CHANNEL)

    try:
        async for message in pubsub.listen():
            if message["type"] != "message":
                continue
            await websocket.send_text(message["data"])
    except WebSocketDisconnect:
        log.info("websocket.disconnected")
    except Exception as e:
        log.error("websocket.error", error=str(e))
    finally:
        await pubsub.unsubscribe(LIVE_CHANNEL, DESKTOP_CHANNEL)
        await pubsub.aclose()
        await redis.aclose()


@router.get("/recent")
async def recent_events(request: Request, count: int = 50):
    # Use the shared app Redis connection — avoids connection pool exhaustion
    redis = request.app.state.redis
    try:
        # xrevrange returns list of (id, fields_dict) tuples
        entries = await redis.xrevrange("nids:events", count=count)
        events = []
        for entry_id, fields in entries:
            try:
                events.append(orjson.loads(fields["data"]))
            except Exception:
                continue
        return events
    except Exception as e:
        log.error("recent_events.error", error=str(e))
        return []
