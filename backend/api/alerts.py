from datetime import datetime
from typing import Optional, List
from fastapi import APIRouter, Depends, Query, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_
from pydantic import BaseModel

from database import get_db
from models import NetworkEventModel
from api.auth import get_current_user, User

router = APIRouter()


class AlertOut(BaseModel):
    id: str
    timestamp: datetime
    source: str
    event_type: str
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: Optional[str]
    severity: str
    alert_data: Optional[dict]
    http_data: Optional[dict]
    dns_data: Optional[dict]
    tls_data: Optional[dict]
    geo_src: Optional[dict]
    geo_dst: Optional[dict]
    ml_scores: Optional[dict]
    acknowledged: bool
    notes: Optional[str]

    class Config:
        from_attributes = True


class AlertUpdate(BaseModel):
    acknowledged: Optional[bool] = None
    notes: Optional[str] = None


class AlertStats(BaseModel):
    total: int
    by_severity: dict
    by_source: dict
    by_event_type: dict


@router.get("", response_model=List[AlertOut])
async def list_alerts(
    severity: Optional[str] = Query(None, description="low|medium|high|critical"),
    source: Optional[str] = Query(None),
    event_type: Optional[str] = Query(None),
    src_ip: Optional[str] = Query(None),
    dst_ip: Optional[str] = Query(None),
    acknowledged: Optional[bool] = Query(None),
    since: Optional[datetime] = Query(None),
    until: Optional[datetime] = Query(None),
    limit: int = Query(100, le=1000),
    offset: int = Query(0),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    filters = []
    if severity:
        filters.append(NetworkEventModel.severity == severity)
    if source:
        filters.append(NetworkEventModel.source == source)
    if event_type:
        filters.append(NetworkEventModel.event_type == event_type)
    if src_ip:
        filters.append(NetworkEventModel.src_ip == src_ip)
    if dst_ip:
        filters.append(NetworkEventModel.dst_ip == dst_ip)
    if acknowledged is not None:
        filters.append(NetworkEventModel.acknowledged == acknowledged)
    if since:
        filters.append(NetworkEventModel.timestamp >= since)
    if until:
        filters.append(NetworkEventModel.timestamp <= until)

    stmt = (
        select(NetworkEventModel)
        .where(and_(*filters) if filters else True)
        .order_by(NetworkEventModel.timestamp.desc())
        .limit(limit)
        .offset(offset)
    )
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/stats", response_model=AlertStats)
async def get_stats(
    since: Optional[datetime] = Query(None),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    # Build filter list; always include a model column so SQLAlchemy can infer
    # the FROM clause even when no 'since' timestamp is provided.
    filters = [NetworkEventModel.id.is_not(None)]
    if since:
        filters.append(NetworkEventModel.timestamp >= since)
    base_filter = and_(*filters)

    total = (
        await db.execute(
            select(func.count(NetworkEventModel.id)).where(base_filter)
        )
    ).scalar()

    sev_rows = await db.execute(
        select(NetworkEventModel.severity, func.count(NetworkEventModel.id))
        .where(base_filter)
        .group_by(NetworkEventModel.severity)
    )
    src_rows = await db.execute(
        select(NetworkEventModel.source, func.count(NetworkEventModel.id))
        .where(base_filter)
        .group_by(NetworkEventModel.source)
    )
    type_rows = await db.execute(
        select(NetworkEventModel.event_type, func.count(NetworkEventModel.id))
        .where(base_filter)
        .group_by(NetworkEventModel.event_type)
    )

    return AlertStats(
        total=total,
        by_severity=dict(sev_rows.all()),
        by_source=dict(src_rows.all()),
        by_event_type=dict(type_rows.all()),
    )


@router.get("/{alert_id}", response_model=AlertOut)
async def get_alert(
    alert_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(
        select(NetworkEventModel).where(NetworkEventModel.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertOut)
async def update_alert(
    alert_id: str,
    body: AlertUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(
        select(NetworkEventModel).where(NetworkEventModel.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if body.acknowledged is not None:
        alert.acknowledged = body.acknowledged
    if body.notes is not None:
        alert.notes = body.notes
    await db.commit()
    await db.refresh(alert)
    return alert
