from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.auth import User, get_current_user
from database import get_db
from models import NetworkEventModel
from config import settings

router = APIRouter()


@router.get("/daily")
async def daily_summary(db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)):
    tz = ZoneInfo(settings.app_timezone)
    today = datetime.now(tz).date()
    start = datetime.combine(today, time.min, tzinfo=tz).astimezone(timezone.utc)
    base = NetworkEventModel.timestamp >= start
    total = (await db.execute(select(func.count(NetworkEventModel.id)).where(base))).scalar_one()
    # Reuse the same SQL expression in SELECT and GROUP BY. PostgreSQL treats
    # separately generated JSON-key bind parameters as distinct expressions.
    signature = NetworkEventModel.alert_data["signature"].as_string()
    attacks = await db.execute(
        select(signature, func.count(NetworkEventModel.id))
        .where(base).group_by(signature)
        .order_by(func.count(NetworkEventModel.id).desc()).limit(5)
    )
    ips = await db.execute(
        select(NetworkEventModel.src_ip, func.count(NetworkEventModel.id))
        .where(base, NetworkEventModel.src_ip.is_not(None)).group_by(NetworkEventModel.src_ip)
        .order_by(func.count(NetworkEventModel.id).desc()).limit(5)
    )
    protocols = await db.execute(
        select(NetworkEventModel.protocol, func.count(NetworkEventModel.id))
        .where(base, NetworkEventModel.protocol.is_not(None)).group_by(NetworkEventModel.protocol)
    )
    return {"date": today.isoformat(), "total_alerts": total,
            "common_attacks": [{"signature": name or "Unknown", "count": count} for name, count in attacks.all()],
            "top_source_ips": [{"ip": ip, "count": count} for ip, count in ips.all()],
            "protocol_distribution": dict(protocols.all())}


@router.get("/trends")
async def alert_trends(period: str = "24h", db: AsyncSession = Depends(get_db), _: User = Depends(get_current_user)):
    if period not in ("24h", "7d"):
        from fastapi import HTTPException
        raise HTTPException(400, "period must be 24h or 7d")
    tz = ZoneInfo(settings.app_timezone); now = datetime.now(tz)
    if period == "24h":
        current = now.replace(minute=0, second=0, microsecond=0)
        bucket_starts = [current - timedelta(hours=23 - i) for i in range(24)]
        start_local = bucket_starts[0]
        key_format = "%H:00"
        def bucket(dt): return dt.replace(minute=0, second=0, microsecond=0)
    else:
        today = now.date()
        bucket_starts = [datetime.combine(today - timedelta(days=6 - i), time.min, tzinfo=tz) for i in range(7)]
        start_local = bucket_starts[0]
        key_format = "%b %d"
        def bucket(dt): return datetime.combine(dt.date(), time.min, tzinfo=tz)
    start_utc = start_local.astimezone(timezone.utc)
    rows = await db.execute(select(NetworkEventModel.timestamp).where(NetworkEventModel.timestamp >= start_utc))
    counts = {item: 0 for item in bucket_starts}
    for (timestamp,) in rows.all():
        local_time = timestamp.replace(tzinfo=timezone.utc).astimezone(tz) if timestamp.tzinfo is None else timestamp.astimezone(tz)
        slot = bucket(local_time)
        if slot in counts: counts[slot] += 1
    return {"period": period, "timezone": settings.app_timezone,
            "points": [{"time": item.strftime(key_format), "count": counts[item]} for item in bucket_starts]}
