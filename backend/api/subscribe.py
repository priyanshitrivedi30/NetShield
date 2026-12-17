"""
subscribe.py — Alert subscription management.

Allows users to register webhook URLs or configure notification thresholds.
Phase 1: store subscriptions in Postgres.
Phase 2: dispatch to Slack / email / PagerDuty.
"""

from datetime import datetime
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import Column, Integer, String, Boolean, DateTime, JSON, select
from pydantic import BaseModel, HttpUrl

from database import get_db, Base
from api.auth import get_current_user, User

router = APIRouter()


# ── ORM Model ─────────────────────────────────────────────────────────────────

class Subscription(Base):
    __tablename__ = "subscriptions"

    id: int = Column(Integer, primary_key=True, autoincrement=True)
    owner: str = Column(String(64), nullable=False, index=True)
    name: str = Column(String(128), nullable=False)
    webhook_url: str = Column(String(512))
    min_severity: str = Column(String(16), default="high")      # low|medium|high|critical
    event_types: list = Column(JSON, default=list)              # [] = all types
    sources: list = Column(JSON, default=list)                  # [] = all sources
    enabled: bool = Column(Boolean, default=True)
    created_at: datetime = Column(DateTime(timezone=True), default=datetime.utcnow)


# ── Schemas ───────────────────────────────────────────────────────────────────

class SubscriptionCreate(BaseModel):
    name: str
    webhook_url: str
    min_severity: str = "high"
    event_types: List[str] = []
    sources: List[str] = []


class SubscriptionOut(BaseModel):
    id: int
    name: str
    webhook_url: str
    min_severity: str
    event_types: List[str]
    sources: List[str]
    enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True


# ── Routes ────────────────────────────────────────────────────────────────────

@router.get("", response_model=List[SubscriptionOut])
async def list_subscriptions(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(Subscription).where(Subscription.owner == user.username)
    )
    return result.scalars().all()


@router.post("", response_model=SubscriptionOut, status_code=201)
async def create_subscription(
    body: SubscriptionCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    sub = Subscription(
        owner=user.username,
        name=body.name,
        webhook_url=body.webhook_url,
        min_severity=body.min_severity,
        event_types=body.event_types,
        sources=body.sources,
    )
    db.add(sub)
    await db.commit()
    await db.refresh(sub)
    return sub


@router.delete("/{sub_id}", status_code=204)
async def delete_subscription(
    sub_id: int,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(Subscription).where(
            Subscription.id == sub_id,
            Subscription.owner == user.username,
        )
    )
    sub = result.scalar_one_or_none()
    if not sub:
        raise HTTPException(status_code=404, detail="Subscription not found")
    await db.delete(sub)
    await db.commit()


@router.patch("/{sub_id}/toggle", response_model=SubscriptionOut)
async def toggle_subscription(
    sub_id: int,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = await db.execute(
        select(Subscription).where(
            Subscription.id == sub_id,
            Subscription.owner == user.username,
        )
    )
    sub = result.scalar_one_or_none()
    if not sub:
        raise HTTPException(status_code=404, detail="Subscription not found")
    sub.enabled = not sub.enabled
    await db.commit()
    await db.refresh(sub)
    return sub
