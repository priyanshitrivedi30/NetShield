"""
eve_tailer.py — Tails Suricata's eve.json, scores events through the
anomaly detector, then publishes to Redis + saves to PostgreSQL.

Flow per line:
  eve.json line → _parse_eve_line() → detector.score() → Redis streams + DB
"""
from __future__ import annotations
import asyncio
import os
import uuid
from datetime import datetime, timezone
import orjson
import aiofiles
import structlog
import redis.asyncio as aioredis
from database import AsyncSessionLocal
from sqlalchemy import text
from anomaly_detector import detector   # self-learning anomaly detector

log = structlog.get_logger()

EVE_JSON_PATH  = "/var/log/suricata/eve.json"
REDIS_URL      = os.getenv("REDIS_URL", "redis://redis:6379/0")
SCORED_STREAM  = "nids:scored:stream"
EVENT_STREAM   = "nids:events"
STREAM_MAX_LEN = 100_000

SEVERITY_MAP = {1: "critical", 2: "high", 3: "medium", 4: "low"}


def _parse_eve_line(line: str) -> dict | None:
    """Parse a raw eve.json line into a normalised event dict."""
    try:
        raw = orjson.loads(line.strip())
    except Exception:
        return None

    # Process alerts AND flow events (flows train the anomaly detector)
    event_type = raw.get("event_type", "")
    if event_type not in ("alert", "anomaly", "flow", "http", "dns", "tls"):
        return None

    alert      = raw.get("alert", {})
    severity_n = alert.get("severity", 3)
    severity   = SEVERITY_MAP.get(severity_n, "medium")

    return {
        "id":         str(uuid.uuid4()),
        "timestamp":  raw.get("timestamp", ""),
        "event_type": event_type,
        "src_ip":     raw.get("src_ip", ""),
        "dst_ip":     raw.get("dest_ip", ""),
        "src_port":   raw.get("src_port"),
        "dst_port":   raw.get("dest_port"),
        "protocol":   raw.get("proto", ""),
        "severity":   severity,
        "source":     "suricata",
        "alert_data": {
            "signature":    alert.get("signature", ""),
            "signature_id": alert.get("signature_id"),
            "category":     alert.get("category", ""),
            "action":       alert.get("action", ""),
        },
        "ml_scores": {},
        "raw":       raw,
    }


async def _save_to_db(event: dict):
    """Persist event to PostgreSQL (only alerts and anomalies, not raw flows)."""
    if event.get("event_type") not in ("alert", "anomaly"):
        return
    try:
        alert_data_json = orjson.dumps(event.get("alert_data", {})).decode()
        ml_scores_json  = orjson.dumps(event.get("ml_scores",  {})).decode()

        # asyncpg requires a real datetime object for TIMESTAMPTZ — rejects ISO strings.
        # Suricata emits timestamps like '2026-06-06T06:05:03.404551+0000';
        # fromisoformat() needs '+00:00' not '+0000', so normalise first.
        ts_raw = event["timestamp"]
        if isinstance(ts_raw, str):
            ts_str = ts_raw.replace("+0000", "+00:00").replace("Z", "+00:00")
            try:
                ts = datetime.fromisoformat(ts_str)
            except ValueError:
                ts = datetime.now(timezone.utc)
        else:
            ts = ts_raw  # already a datetime object

        async with AsyncSessionLocal() as db:
            # asyncpg does not support the SQLAlchemy :name::type cast syntax.
            # The :: after a named param breaks asyncpg's param parser.
            # Use standard SQL CAST(:name AS jsonb) instead — fully compatible.
            await db.execute(
                text("""
                    INSERT INTO network_events
                        (id, timestamp, event_type, src_ip, dst_ip, src_port, dst_port,
                         protocol, severity, source, alert_data, ml_scores)
                    VALUES
                        (:id, :timestamp, :event_type, :src_ip, :dst_ip, :src_port,
                         :dst_port, :protocol, :severity, :source,
                         CAST(:alert_data AS jsonb), CAST(:ml_scores AS jsonb))
                    ON CONFLICT (id) DO NOTHING
                """),
                {
                    "id":         event["id"],
                    "timestamp":  ts,
                    "event_type": event["event_type"],
                    "src_ip":     event.get("src_ip", ""),
                    "dst_ip":     event.get("dst_ip", ""),
                    "src_port":   event.get("src_port"),
                    "dst_port":   event.get("dst_port"),
                    "protocol":   event.get("protocol", ""),
                    "severity":   event.get("severity", "medium"),
                    "source":     event.get("source", "suricata"),
                    "alert_data": alert_data_json,
                    "ml_scores":  ml_scores_json,
                },
            )
            await db.commit()
    except Exception as e:
        log.warning("eve_tailer.db_save_failed", error=str(e))


async def tail_eve_json():
    """
    Main loop: tail eve.json indefinitely.
    Every event goes through the anomaly detector before publishing.
    Handles:
      - File not existing yet (Suricata still starting up)
      - Log rotation (inode change detection)
    """
    redis   = await aioredis.from_url(REDIS_URL, decode_responses=True)
    log.info("eve_tailer.started", path=EVE_JSON_PATH)
    log.info(
        "anomaly_detector.warming_up",
        target=1000,
        message="Collecting baseline traffic — anomaly detection active after 1000 flow events",
    )

    current_inode = None
    pos           = 0

    while True:
        if not os.path.exists(EVE_JSON_PATH):
            await asyncio.sleep(2)
            continue

        stat  = os.stat(EVE_JSON_PATH)
        inode = stat.st_ino

        if inode != current_inode:
            # First open: start from 30 seconds worth of backlog so we catch
            # events from fast scans that finish before the tailer is ready.
            # Log rotation (new inode): start from beginning of the new file.
            if current_inode is None:
                # Read the last 256KB of the file — catches recent rapid scans
                # without replaying the entire history into the live stream.
                file_size = os.path.getsize(EVE_JSON_PATH)
                pos = max(0, file_size - 256 * 1024)
            else:
                pos = 0  # fresh file after log rotation
            current_inode = inode
            log.info("eve_tailer.file_opened", inode=inode, pos=pos,
                     mode="backlog" if pos > 0 else "rotation")

        try:
            async with aiofiles.open(EVE_JSON_PATH, "r") as f:
                await f.seek(pos)
                while True:
                    line = await f.readline()

                    if not line:
                        pos = await f.tell()
                        await asyncio.sleep(0.1)
                        # Detect rotation
                        if not os.path.exists(EVE_JSON_PATH) \
                                or os.stat(EVE_JSON_PATH).st_ino != current_inode:
                            break
                        continue

                    event = _parse_eve_line(line)
                    if not event:
                        continue

                    # ── Anomaly scoring (always runs, even during warmup) ──────
                    scored_event = await detector.score(event)

                    # ── Only publish alerts+anomalies to dashboard / dispatcher ─
                    if scored_event["event_type"] in ("alert", "anomaly"):
                        payload = orjson.dumps(
                            {k: v for k, v in scored_event.items() if k != "raw"}
                        ).decode()
                        # Publish to:
                        #  1. nids:live pubsub  → WebSocket endpoint → dashboard live stream
                        #  2. nids:scored:stream → dispatcher → threshold check → email + desktop push
                        #  3. nids:events stream → /api/events/recent endpoint
                        await asyncio.gather(
                            redis.publish("nids:live", payload),
                            redis.xadd(SCORED_STREAM, {"data": payload},
                                       maxlen=STREAM_MAX_LEN, approximate=True),
                            redis.xadd(EVENT_STREAM,  {"data": payload},
                                       maxlen=STREAM_MAX_LEN, approximate=True),
                            return_exceptions=True,
                        )
                        # Save to DB separately — mixing an async def with redis
                        # coroutines inside gather causes a "Future vs coroutine"
                        # type error in some asyncpg/asyncio combinations.
                        await _save_to_db(scored_event)
                        log.debug(
                            "eve_tailer.event_published",
                            severity=scored_event["severity"],
                            src=scored_event["src_ip"],
                            anomaly_score=scored_event["ml_scores"].get("anomaly_score"),
                        )

        except Exception as e:
            log.error("eve_tailer.error", error=str(e))
            await asyncio.sleep(2)