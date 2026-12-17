"""
eve_tailer.py — follows Suricata's eve.json and stores alerts in PostgreSQL.

    eve.json line -> parse -> database (alerts only)
"""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import datetime, timezone

import aiofiles
import orjson
import structlog

from config import settings
from database import AsyncSessionLocal
from models import NetworkEventModel

log = structlog.get_logger()

SEVERITY_MAP = {1: "critical", 2: "high", 3: "medium", 4: "low"}
STORED_TYPES = ("alert",)
BACKLOG_BYTES = 1024 * 1024          # on startup, re-read at most the last 1 MB
_NAMESPACE = uuid.UUID("6f1f0c1e-3b0a-4c55-9d53-0a5b1c2d3e4f")


def _parse_timestamp(value: str) -> datetime:
    """Suricata writes '2026-06-06T06:05:03.404551+0000'; fromisoformat needs '+00:00'."""
    try:
        return datetime.fromisoformat(value.replace("+0000", "+00:00").replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return datetime.now(timezone.utc)


def parse_eve_line(line: str) -> dict | None:
    """Turn one eve.json line into a normalised event dict (or None to skip it)."""
    try:
        raw = orjson.loads(line.strip())
    except Exception:
        return None
    if raw.get("event_type") not in STORED_TYPES:
        return None

    alert = raw.get("alert") or {}
    http = raw.get("http") or {}
    return {
        # Same line -> same id, so re-reading the file after a restart never duplicates alerts.
        "id":           str(uuid.uuid5(_NAMESPACE, line.strip())),
        "timestamp":    raw.get("timestamp", ""),
        "event_type":   raw["event_type"],
        "src_ip":       raw.get("src_ip", ""),
        "dst_ip":       raw.get("dest_ip", ""),
        "src_port":     raw.get("src_port"),
        "dst_port":     raw.get("dest_port"),
        "protocol":     raw.get("proto", ""),
        "community_id": raw.get("community_id"),
        "severity":     SEVERITY_MAP.get(alert.get("severity", 3), "medium"),
        "source":       "suricata",
        "alert_data": {
            "signature":    alert.get("signature", ""),
            "signature_id": alert.get("signature_id"),
            "category":     alert.get("category", ""),
            "action":       alert.get("action", ""),
        },
        "http_data": ({"method": http.get("http_method"), "uri": http.get("url"),
                       "host": http.get("hostname"), "status_code": http.get("status")}
                      if http else None),
    }


async def save_event(event: dict) -> bool:
    """Insert an alert. Returns False if it was already stored."""
    async with AsyncSessionLocal() as db:
        if await db.get(NetworkEventModel, event["id"]):
            return False
        db.add(NetworkEventModel(
            id=event["id"],
            timestamp=_parse_timestamp(event["timestamp"]),
            source=event["source"],
            event_type=event["event_type"],
            src_ip=event.get("src_ip"), dst_ip=event.get("dst_ip"),
            src_port=event.get("src_port"), dst_port=event.get("dst_port"),
            protocol=event.get("protocol"),
            community_id=event.get("community_id"),
            severity=event.get("severity", "medium"),
            alert_data=event.get("alert_data"),
            http_data=event.get("http_data"),
        ))
        await db.commit()
        return True


async def handle_line(line: str) -> None:
    event = parse_eve_line(line)
    if not event:
        return
    await save_event(event)


async def tail_eve_json() -> None:
    path = settings.eve_json_path
    log.info("eve_tailer.started", path=path)
    inode, pos = None, 0

    while True:
        try:
            if not os.path.exists(path):          # Suricata may still be starting
                await asyncio.sleep(2)
                continue

            current = os.stat(path).st_ino
            if current != inode:                  # first open, or the log was rotated
                size = os.path.getsize(path)
                pos = max(0, size - BACKLOG_BYTES) if inode is None else 0
                inode = current

            async with aiofiles.open(path, "r") as f:
                await f.seek(pos)
                while True:
                    line = await f.readline()
                    if not line:
                        pos = await f.tell()
                        await asyncio.sleep(0.2)
                        if not os.path.exists(path) or os.stat(path).st_ino != inode:
                            break                 # rotated -> reopen
                        continue
                    if not line.endswith("\n"):   # half-written line; wait for the rest
                        await f.seek(pos)
                        await asyncio.sleep(0.2)
                        continue
                    pos = await f.tell()
                    try:
                        await handle_line(line)
                    except Exception as e:
                        log.warning("eve_tailer.event_failed", error=str(e))
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.error("eve_tailer.error", error=str(e))
            await asyncio.sleep(2)
