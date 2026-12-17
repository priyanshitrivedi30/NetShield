"""
firewall.py — Block / unblock IP endpoints.

Uses the CyberCare Docker SDK pattern:
  backend writes to /var/log/suricata/blocked_ips.txt (shared volume)
  entrypoint.sh blocker daemon reads it and applies iptables DROP rules

Also stores blocked IPs in Redis so the dashboard can show them.
"""

from __future__ import annotations
import os
import ipaddress
import time
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
import redis.asyncio as aioredis
import structlog

from api.auth import get_current_user, User
from config import settings

try:
    import sensor_client as _sensor_client
except Exception:
    _sensor_client = None  # Docker socket not available; file-based unblock still works

log = structlog.get_logger()
router = APIRouter()

BLOCKED_IPS_FILE = "/var/log/suricata/blocked_ips.txt"
REDIS_BLOCKED_KEY = "nids:blocked_ips"


def _validate_ip(ip: str) -> str:
    try:
        ipaddress.ip_address(ip)
        return ip
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {ip}")


async def _get_redis() -> aioredis.Redis:
    return await aioredis.from_url(settings.redis_url, decode_responses=True)


# ── File-based block (picked up by iptables daemon in sensor) ─────────────────

def _write_block_file(ip: str):
    """Write IP to shared blocklist file. Sensor daemon picks it up within 5s."""
    os.makedirs(os.path.dirname(BLOCKED_IPS_FILE), exist_ok=True)

    # Read existing
    existing = set()
    try:
        with open(BLOCKED_IPS_FILE) as f:
            existing = {l.strip() for l in f if l.strip() and not l.startswith("#")}
    except FileNotFoundError:
        pass

    existing.add(ip)

    with open(BLOCKED_IPS_FILE, "w") as f:
        f.write("# NetShield blocked IPs — managed automatically\n")
        for blocked_ip in sorted(existing):
            f.write(blocked_ip + "\n")

    log.info("firewall.block_file_updated", ip=ip)


def _remove_block_file(ip: str):
    """Remove IP from blocklist file."""
    existing = set()
    try:
        with open(BLOCKED_IPS_FILE) as f:
            existing = {l.strip() for l in f if l.strip() and not l.startswith("#")}
    except FileNotFoundError:
        return

    existing.discard(ip)

    with open(BLOCKED_IPS_FILE, "w") as f:
        f.write("# NetShield blocked IPs — managed automatically\n")
        for blocked_ip in sorted(existing):
            f.write(blocked_ip + "\n")


# ── Pydantic schemas ──────────────────────────────────────────────────────────

class BlockRequest(BaseModel):
    ip: str
    reason: Optional[str] = None
    duration_minutes: Optional[int] = None  # None = permanent


class BlockedIP(BaseModel):
    ip: str
    reason: str
    blocked_at: float
    blocked_by: str
    duration_minutes: Optional[int]
    expires_at: Optional[float]


class FirewallStatus(BaseModel):
    ips_mode: str
    blocked_count: int
    blocked_ips: List[BlockedIP]


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("/status", response_model=FirewallStatus)
async def get_firewall_status(user: User = Depends(get_current_user)):
    """Return current IPS mode and list of blocked IPs."""
    redis = await _get_redis()
    try:
        ips_mode = os.getenv("IPS_MODE", "false").strip().lower()

        # Load blocked IPs from Redis
        raw = await redis.hgetall(REDIS_BLOCKED_KEY)
        blocked = []
        import json
        for ip, data_str in raw.items():
            try:
                data = json.loads(data_str)
                blocked.append(BlockedIP(**data))
            except Exception:
                pass

        return FirewallStatus(
            ips_mode=ips_mode,
            blocked_count=len(blocked),
            blocked_ips=sorted(blocked, key=lambda x: x.blocked_at, reverse=True),
        )
    finally:
        await redis.aclose()


@router.post("/block", response_model=BlockedIP)
async def block_ip(
    body: BlockRequest,
    user: User = Depends(get_current_user),
):
    """Block an IP address. Writes to shared file + iptables via sensor daemon."""
    if user.role not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    ip = _validate_ip(body.ip)
    now = time.time()
    expires = now + body.duration_minutes * 60 if body.duration_minutes else None

    record = BlockedIP(
        ip=ip,
        reason=body.reason or "Manually blocked",
        blocked_at=now,
        blocked_by=user.username,
        duration_minutes=body.duration_minutes,
        expires_at=expires,
    )

    # Write to shared volume file (sensor blocker daemon picks this up)
    try:
        _write_block_file(ip)
    except Exception as e:
        log.warning("firewall.file_write_failed", error=str(e),
                    hint="suricata-logs volume may not be mounted to backend")

    # Store in Redis for dashboard
    redis = await _get_redis()
    try:
        import json
        await redis.hset(REDIS_BLOCKED_KEY, ip, json.dumps(record.model_dump()))

        # Publish live event so dashboard updates instantly
        await redis.publish("nids:live", json.dumps({
            "type": "ip_blocked",
            "ip": ip,
            "reason": record.reason,
            "blocked_by": user.username,
        }))

        log.info("firewall.ip_blocked", ip=ip, by=user.username, reason=record.reason)
        return record
    finally:
        await redis.aclose()


@router.post("/unblock/{ip}")
async def unblock_ip(
    ip: str,
    user: User = Depends(get_current_user),
):
    """Unblock an IP address."""
    if user.role not in ("admin", "analyst"):
        raise HTTPException(status_code=403, detail="Insufficient permissions")

    ip = _validate_ip(ip)

    # Remove from file
    try:
        _remove_block_file(ip)
    except Exception as e:
        log.warning("firewall.file_remove_failed", error=str(e))

    # Remove from Redis
    redis = await _get_redis()
    try:
        await redis.hdel(REDIS_BLOCKED_KEY, ip)

        # Also exec iptables unblock directly into sensor container
        if _sensor_client is not None:
            try:
                _sensor_client.exec_in_sensor(["iptables", "-D", "FORWARD", "-s", ip, "-j", "DROP"])
                _sensor_client.exec_in_sensor(["iptables", "-D", "INPUT",   "-s", ip, "-j", "DROP"])
            except Exception as e:
                log.warning("firewall.iptables_unblock_failed", error=str(e))
        else:
            log.info("firewall.iptables_skip", reason="sensor_client unavailable; file-based unblock applied")

        log.info("firewall.ip_unblocked", ip=ip, by=user.username)
        return {"status": "unblocked", "ip": ip}
    finally:
        await redis.aclose()


@router.get("/mode")
async def get_ips_mode(user: User = Depends(get_current_user)):
    """Return current IPS/IDS mode."""
    ips_active = os.getenv("IPS_MODE", "false").strip().lower() == "true"
    return {
        "mode": "IPS" if ips_active else "IDS",
        "description": "IPS=inline blocking active" if ips_active else "IDS=passive monitoring",
    }


# ── IPS/IDS mode toggle ───────────────────────────────────────────────────────

class ModeUpdate(BaseModel):
    mode: str   # "IPS" or "IDS"


@router.patch("/mode")
async def set_ips_mode(
    body: ModeUpdate,
    user: User = Depends(get_current_user),
):
    """
    Toggle IPS (active blocking) vs IDS (passive monitoring) mode at runtime.
    Writes IPS_MODE env var and patches .env file.
    """
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")

    if body.mode not in ("IPS", "IDS"):
        raise HTTPException(status_code=400, detail="mode must be 'IPS' or 'IDS'")

    ips_value = "true" if body.mode == "IPS" else "false"
    os.environ["IPS_MODE"] = ips_value

    # Patch .env
    env_path = "/app/.env" if os.path.exists("/app/.env") else ".env"
    try:
        with open(env_path) as f:
            lines = f.readlines()
        updated = False
        result = []
        for line in lines:
            if line.strip().startswith("IPS_MODE"):
                result.append(f"IPS_MODE={ips_value}\n")
                updated = True
            else:
                result.append(line)
        if not updated:
            result.append(f"IPS_MODE={ips_value}\n")
        with open(env_path, "w") as f:
            f.writelines(result)
    except Exception:
        pass  # non-fatal — env var is already set in process

    log.info("firewall.mode_changed", mode=body.mode, by=user.username)
    return {
        "mode": body.mode,
        "ips_mode": ips_value,
        "description": "Inline blocking active — matched threats will be dropped" if body.mode == "IPS"
                       else "Passive monitoring — threats are logged and alerted but not blocked",
    }
