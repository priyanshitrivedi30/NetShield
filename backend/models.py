from datetime import datetime, timezone
from sqlalchemy import String, DateTime, Float, Integer, JSON, Index, Boolean
from sqlalchemy.orm import Mapped, mapped_column
from database import Base


class NetworkEventModel(Base):
    __tablename__ = "network_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    source: Mapped[str] = mapped_column(String(32), index=True)
    event_type: Mapped[str] = mapped_column(String(32), index=True)

    src_ip: Mapped[str | None] = mapped_column(String(45))
    dst_ip: Mapped[str | None] = mapped_column(String(45))
    src_port: Mapped[int | None] = mapped_column(Integer)
    dst_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(16))
    community_id: Mapped[str | None] = mapped_column(String(64), index=True)

    severity: Mapped[str] = mapped_column(String(16), index=True, default="low")

    # JSON blobs for protocol details
    alert_data: Mapped[dict | None] = mapped_column(JSON)
    http_data: Mapped[dict | None] = mapped_column(JSON)
    dns_data: Mapped[dict | None] = mapped_column(JSON)
    tls_data: Mapped[dict | None] = mapped_column(JSON)
    geo_src: Mapped[dict | None] = mapped_column(JSON)
    geo_dst: Mapped[dict | None] = mapped_column(JSON)
    ml_scores: Mapped[dict | None] = mapped_column(JSON)

    # Triage
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(String(1024))

    __table_args__ = (
        Index("ix_events_ts_severity", "timestamp", "severity"),
        Index("ix_events_src_ip", "src_ip"),
        Index("ix_events_dst_ip", "dst_ip"),
    )


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    hashed_password: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(16), default="analyst")  # admin | analyst
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # Use timezone-aware now() — datetime.utcnow is deprecated in Python 3.12+
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
