"""
notifications.py — Notification config API + test + live-save endpoints.

GET   /api/notifications/config   — read current config
PATCH /api/notifications/config   — save email/threshold settings at runtime
POST  /api/notifications/test-email   — send test email
POST  /api/notifications/test-desktop — trigger desktop push
"""
from __future__ import annotations
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr
from typing import Optional
import redis.asyncio as aioredis
import orjson
import os
import re

from api.auth import get_current_user, User
from config import settings

router = APIRouter()


# ── Pydantic schema for PATCH body ────────────────────────────────────────────

class NotifConfigUpdate(BaseModel):
    smtp_host:                Optional[str]   = None
    smtp_port:                Optional[int]   = None
    smtp_user:                Optional[str]   = None
    smtp_password:            Optional[str]   = None
    smtp_from:                Optional[str]   = None
    alert_email_to:           Optional[str]   = None
    threshold_critical:       Optional[int]   = None
    threshold_high:           Optional[int]   = None
    threshold_medium:         Optional[int]   = None
    threshold_window_seconds: Optional[int]   = None
    alert_cooldown_seconds:   Optional[int]   = None


# ── Helpers ───────────────────────────────────────────────────────────────────

def _update_env_file(updates: dict[str, str]):
    """
    Patch the .env file in-place with new key=value pairs.
    Adds missing keys and updates existing ones.
    Works whether .env is in /app (container) or cwd.
    """
    env_path = "/app/.env" if os.path.exists("/app/.env") else ".env"

    try:
        with open(env_path, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        lines = []

    result = []
    updated = set()

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("#") or "=" not in stripped:
            result.append(line)
            continue
        key = stripped.split("=", 1)[0].strip().upper()
        if key in updates:
            result.append(f"{key}={updates[key]}\n")
            updated.add(key)
        else:
            result.append(line)

    # Append any keys that weren't already in the file
    for key, val in updates.items():
        if key not in updated:
            result.append(f"{key}={val}\n")

    with open(env_path, "w") as f:
        f.writelines(result)


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/config")
async def get_config(user: User = Depends(get_current_user)):
    """Return current notification config (never returns raw password)."""
    return {
        "smtp_host":                settings.smtp_host,
        "smtp_port":                settings.smtp_port,
        "smtp_user":                settings.smtp_user,
        "smtp_from":                settings.smtp_from,
        "smtp_configured":          bool(settings.smtp_user and settings.smtp_password),
        "smtp_password_set":        bool(settings.smtp_password),
        "alert_email_to":           settings.alert_email_to,
        "threshold_critical":       settings.threshold_critical,
        "threshold_high":           settings.threshold_high,
        "threshold_medium":         settings.threshold_medium,
        "threshold_window_seconds": settings.threshold_window_seconds,
        "alert_cooldown_seconds":   settings.alert_cooldown_seconds,
    }


@router.patch("/config")
async def save_config(
    body: NotifConfigUpdate,
    user: User = Depends(get_current_user),
):
    """
    Save notification config at runtime.
    Updates in-memory settings object immediately (no restart needed for email/thresholds).
    Also patches .env file so the changes survive container restarts.
    """
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required to change config")

    env_updates: dict[str, str] = {}
    changed = []

    field_map = {
        "smtp_host":                ("smtp_host",                str),
        "smtp_port":                ("smtp_port",                int),
        "smtp_user":                ("smtp_user",                str),
        "smtp_password":            ("smtp_password",            str),
        "smtp_from":                ("smtp_from",                str),
        "alert_email_to":           ("alert_email_to",           str),
        "threshold_critical":       ("threshold_critical",       int),
        "threshold_high":           ("threshold_high",           int),
        "threshold_medium":         ("threshold_medium",         int),
        "threshold_window_seconds": ("threshold_window_seconds", int),
        "alert_cooldown_seconds":   ("alert_cooldown_seconds",   int),
    }

    for field, (attr, cast) in field_map.items():
        val = getattr(body, field)
        if val is not None:
            # Update live settings object
            setattr(settings, attr, cast(val))
            # Queue for .env patch
            env_key = field.upper()
            env_updates[env_key] = str(val)
            changed.append(field)

    # Also reset the threshold cache in notifier
    try:
        from api import notifier
        notifier.THRESHOLDS = {}   # force re-read next event
    except Exception:
        pass

    # Write to .env
    if env_updates:
        try:
            _update_env_file(env_updates)
        except Exception as e:
            # Non-fatal — settings are live, .env just won't persist
            pass

    return {
        "status": "saved",
        "changed": changed,
        "smtp_configured": bool(settings.smtp_user and settings.smtp_password),
        "alert_email_to": settings.alert_email_to,
    }


@router.post("/test-email")
async def test_email(user: User = Depends(get_current_user)):
    """Send a test email using current SMTP config."""
    if not settings.smtp_user or not settings.smtp_password:
        raise HTTPException(
            status_code=400,
            detail="SMTP not configured — set your Gmail address and App Password first."
        )
    if not settings.alert_email_to:
        raise HTTPException(
            status_code=400,
            detail="Alert email recipient not set — fill in the 'Send alerts to' field."
        )

    test_event = {
        "id": "test-001",
        "severity": "critical",
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.0.5",
        "protocol": "TCP",
        "event_type": "alert",
        "timestamp": "2026-05-17T10:00:00Z",
        "ml_scores": {"anomaly_score": 0.95, "label": "attack"},
        "alert_data": {"signature": "TEST — NetShield email notification test"},
    }

    from api.notifier import _send_email
    await _send_email("critical", test_event)
    return {"status": "sent", "to": settings.alert_email_to}


@router.post("/test-desktop")
async def test_desktop(user: User = Depends(get_current_user)):
    """Fire a desktop push notification to all connected WebSocket clients."""
    redis = await aioredis.from_url(settings.redis_url, decode_responses=True)
    try:
        payload = {
            "type": "desktop_push",
            "severity": "critical",
            "title": "🔴 NetShield Test Alert — CRITICAL",
            "body": "This is a test notification. src: 192.168.1.100 → 10.0.0.5",
            "timestamp": "",
            "src_ip": "192.168.1.100",
            "event_id": "test-001",
        }
        await redis.publish("nids:desktop:push", orjson.dumps(payload).decode())
        return {"status": "published"}
    finally:
        await redis.aclose()
