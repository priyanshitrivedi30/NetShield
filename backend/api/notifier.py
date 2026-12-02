"""
notifier.py — Email + desktop push notification engine.

Triggered when alert thresholds are crossed. Sends:
  1. Email via SMTP (Gmail / any SMTP server)
  2. Browser desktop notification via WebSocket push
  3. Throttled by cooldown so inbox doesn't flood
"""

from __future__ import annotations
import asyncio
import time
import os
from collections import defaultdict, deque
from typing import Optional
import aiosmtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import structlog
import redis.asyncio as aioredis
import orjson

log = structlog.get_logger()

# ── Pull settings lazily to avoid circular import at module load ──────────────
def _cfg():
    from config import settings
    return settings

# ── Rolling window counter ────────────────────────────────────────────────────
# Keeps a deque of timestamps per severity, evicts old ones each check
_window: dict[str, deque] = defaultdict(deque)

# ── Cooldown tracker — last alert sent time per severity ─────────────────────
_last_alert: dict[str, float] = {}

# ── Desktop push channel (broadcast to all WS clients) ───────────────────────
DESKTOP_PUSH_CHANNEL = "nids:desktop:push"

SEV_EMOJI = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
}

SEV_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}

def _get_thresholds() -> dict[str, int]:
    # Problem 12: always reload from config so threshold changes apply instantly
    cfg = _cfg()
    return {
        "critical": cfg.threshold_critical,
        "high":     cfg.threshold_high,
        "medium":   cfg.threshold_medium,
    }


def _record_event(severity: str) -> Optional[str]:
    """
    Record one event into the rolling window.
    Returns the severity level that crossed its threshold, or None.
    """
    cfg = _cfg()
    now = time.time()
    cutoff = now - cfg.threshold_window_seconds
    thresholds = _get_thresholds()

    if severity not in thresholds:
        return None  # "low" — no threshold

    window = _window[severity]
    window.append(now)

    # Evict events outside window
    while window and window[0] < cutoff:
        window.popleft()

    count = len(window)
    limit = thresholds[severity]

    # Check cooldown
    last = _last_alert.get(severity, 0)
    if now - last < cfg.alert_cooldown_seconds:
        return None  # still cooling down

    if count >= limit:
        _last_alert[severity] = now
        return severity

    return None


async def process_event(event: dict, redis: aioredis.Redis):
    """
    Called for every scored event. Checks thresholds and fires notifications.
    """
    severity = event.get("severity", "low")
    triggered = _record_event(severity)

    if triggered:
        log.info("notifier.threshold_crossed", severity=triggered,
                 count=len(_window[triggered]))
        await _fire_notifications(triggered, event, redis)


async def _fire_notifications(severity: str, event: dict, redis: aioredis.Redis):
    """Fire email + desktop push concurrently."""
    tasks = [
        _send_desktop_push(severity, event, redis),
        _send_email(severity, event),
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    for r in results:
        if isinstance(r, Exception):
            log.error("notifier.dispatch_error", error=str(r))


# ── Desktop push ──────────────────────────────────────────────────────────────

async def _send_desktop_push(severity: str, event: dict, redis: aioredis.Redis):
    """
    Publish a special 'desktop_push' message to Redis pubsub.
    The frontend WebSocket picks this up and calls Notification API.
    """
    cfg = _cfg()
    payload = {
        "type": "desktop_push",
        "severity": severity,
        "title": f"{SEV_EMOJI.get(severity, '')} NetShield Alert — {severity.upper()}",
        "body": _alert_summary(event),
        "timestamp": event.get("timestamp", ""),
        "src_ip": event.get("src_ip", ""),
        "event_id": event.get("id", ""),
        "threshold_critical": cfg.threshold_critical,
        "threshold_high": cfg.threshold_high,
        "threshold_medium": cfg.threshold_medium,
        "window_seconds": cfg.threshold_window_seconds,
    }
    await redis.publish(DESKTOP_PUSH_CHANNEL, orjson.dumps(payload).decode())
    log.info("notifier.desktop_push_sent", severity=severity)


# ── Email ─────────────────────────────────────────────────────────────────────

async def _send_email(severity: str, event: dict):
    """Send HTML email via SMTP. Skips silently if smtp_user not configured."""
    cfg = _cfg()

    if not cfg.smtp_user or not cfg.smtp_password or not cfg.alert_email_to:
        log.info("notifier.email_skipped", reason="SMTP not configured in .env")
        return

    subject = f"[NetShield] {SEV_EMOJI.get(severity,'')} {severity.upper()} Alert — {event.get('src_ip','unknown')}"
    html = _build_email_html(severity, event)
    plain = _build_email_plain(severity, event)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"]    = cfg.smtp_from or cfg.smtp_user
    msg["To"]      = cfg.alert_email_to
    msg.attach(MIMEText(plain, "plain"))
    msg.attach(MIMEText(html,  "html"))

    try:
        await aiosmtplib.send(
            msg,
            hostname=cfg.smtp_host,
            port=cfg.smtp_port,
            username=cfg.smtp_user,
            password=cfg.smtp_password,
            start_tls=True,
            timeout=15,
        )
        log.info("notifier.email_sent", to=cfg.alert_email_to, severity=severity)
    except Exception as e:
        log.error("notifier.email_failed", error=str(e))


def _alert_summary(event: dict) -> str:
    sig = ""
    if event.get("alert_data"):
        sig = event["alert_data"].get("signature", "")
    parts = []
    if event.get("src_ip"): parts.append(f"{event['src_ip']}")
    if event.get("dst_ip"): parts.append(f"→ {event['dst_ip']}")
    if sig: parts.append(f"| {sig}")
    return " ".join(parts) if parts else event.get("event_type", "Network event")


def _build_email_plain(severity: str, event: dict) -> str:
    cfg = _cfg()
    return f"""NetShield Security Alert
{'='*40}
Severity:   {severity.upper()}
Source IP:  {event.get('src_ip', 'unknown')}
Dest IP:    {event.get('dst_ip', 'unknown')}
Protocol:   {event.get('protocol', 'unknown')}
Event type: {event.get('event_type', 'unknown')}
Timestamp:  {event.get('timestamp', '')}

ML Scores:
  Anomaly score: {(event.get('ml_scores') or {}).get('anomaly_score', 'N/A')}
  Label:         {(event.get('ml_scores') or {}).get('label', 'N/A')}

Alert triggered because {severity} alert count reached threshold
({cfg.threshold_critical if severity=='critical' else cfg.threshold_high if severity=='high' else cfg.threshold_medium} events in {cfg.threshold_window_seconds}s window).

View in dashboard: http://localhost
"""


def _build_email_html(severity: str, event: dict) -> str:
    cfg = _cfg()
    colors = {
        "critical": ("#7f1d1d", "#ef4444"),
        "high":     ("#7c2d12", "#f97316"),
        "medium":   ("#713f12", "#eab308"),
        "low":      ("#14532d", "#22c55e"),
    }
    bg, accent = colors.get(severity, ("#1e293b", "#64748b"))
    ml = event.get("ml_scores") or {}
    sig = ""
    if event.get("alert_data"):
        sig = event["alert_data"].get("signature", "")
    threshold = cfg.threshold_critical if severity == "critical" else \
                cfg.threshold_high if severity == "high" else cfg.threshold_medium

    return f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width"/></head>
<body style="margin:0;padding:0;background:#0f172a;font-family:system-ui,sans-serif;">
<table width="100%" cellpadding="0" cellspacing="0">
<tr><td align="center" style="padding:32px 16px;">
<table width="560" cellpadding="0" cellspacing="0" style="background:#1e293b;border-radius:12px;overflow:hidden;">

  <!-- Header -->
  <tr><td style="background:{bg};padding:24px 32px;border-left:4px solid {accent};">
    <div style="font-size:11px;color:{accent};font-weight:600;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;">
      NetShield Security Alert
    </div>
    <div style="font-size:24px;font-weight:700;color:#f1f5f9;">
      {SEV_EMOJI.get(severity,'')} {severity.upper()} Threshold Crossed
    </div>
    <div style="font-size:13px;color:#94a3b8;margin-top:6px;">
      {threshold}+ alerts in {cfg.threshold_window_seconds}s window triggered this notification
    </div>
  </td></tr>

  <!-- Event details -->
  <tr><td style="padding:24px 32px;">
    <table width="100%" cellpadding="0" cellspacing="0">
      {''.join(f'<tr><td style="padding:6px 0;border-bottom:1px solid #334155;"><span style="color:#64748b;font-size:12px;">{k}</span></td><td style="padding:6px 0;border-bottom:1px solid #334155;color:#f1f5f9;font-size:13px;text-align:right;">{v}</td></tr>' for k,v in [
          ("Source IP", event.get("src_ip","—")),
          ("Destination IP", event.get("dst_ip","—")),
          ("Protocol", event.get("protocol","—")),
          ("Event type", event.get("event_type","—")),
          ("Timestamp", event.get("timestamp","—")),
          ("ML anomaly score", f"{ml.get('anomaly_score',0)*100:.1f}%" if ml.get("anomaly_score") else "—"),
          ("ML label", ml.get("label","—")),
      ])}
    </table>
    {f'<div style="margin-top:16px;padding:12px;background:#0f172a;border-radius:6px;font-family:monospace;font-size:12px;color:#94a3b8;">{sig}</div>' if sig else ""}
  </td></tr>

  <!-- CTA -->
  <tr><td style="padding:0 32px 28px;">
    <a href="http://localhost/alerts"
       style="display:inline-block;background:{accent};color:#fff;text-decoration:none;
              padding:10px 24px;border-radius:6px;font-size:13px;font-weight:600;">
      View in dashboard →
    </a>
  </td></tr>

  <!-- Footer -->
  <tr><td style="padding:16px 32px;background:#0f172a;border-top:1px solid #1e293b;">
    <div style="font-size:11px;color:#475569;">
      Sent by NetShield · Adjust thresholds in your .env file
    </div>
  </td></tr>

</table>
</td></tr>
</table>
</body>
</html>"""
