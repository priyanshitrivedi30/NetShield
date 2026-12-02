-- NetShield Database Init — runs only on first start (fresh volume)

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS network_events (
    id              VARCHAR(36) PRIMARY KEY,
    timestamp       TIMESTAMPTZ NOT NULL,
    source          VARCHAR(32) NOT NULL,
    event_type      VARCHAR(32) NOT NULL,
    src_ip          VARCHAR(45),
    dst_ip          VARCHAR(45),
    src_port        INTEGER,
    dst_port        INTEGER,
    protocol        VARCHAR(16),
    community_id    VARCHAR(64),
    severity        VARCHAR(16) NOT NULL DEFAULT 'low',
    alert_data      JSONB,
    http_data       JSONB,
    dns_data        JSONB,
    tls_data        JSONB,
    geo_src         JSONB,
    geo_dst         JSONB,
    ml_scores       JSONB,
    acknowledged    BOOLEAN NOT NULL DEFAULT FALSE,
    notes           VARCHAR(1024)
);
CREATE INDEX IF NOT EXISTS ix_events_ts       ON network_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_events_severity ON network_events (severity);
CREATE INDEX IF NOT EXISTS ix_events_source   ON network_events (source);
CREATE INDEX IF NOT EXISTS ix_events_src_ip   ON network_events (src_ip);
CREATE INDEX IF NOT EXISTS ix_events_dst_ip   ON network_events (dst_ip);

CREATE TABLE IF NOT EXISTS users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(64) UNIQUE NOT NULL,
    hashed_password VARCHAR(256) NOT NULL,
    role            VARCHAR(16) NOT NULL DEFAULT 'analyst',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- IMPORTANT: No default admin user is seeded here for security reasons.
-- Create an admin account on first run using the management script:
--   docker exec -it nids-backend python -c "
--     import asyncio
--     from database import AsyncSessionLocal
--     from models import User
--     from passlib.context import CryptContext
--     pwd = CryptContext(schemes=['bcrypt'])
--     async def create():
--         async with AsyncSessionLocal() as db:
--             u = User(username='admin', hashed_password=pwd.hash('CHANGE_ME'), role='admin')
--             db.add(u); await db.commit()
--     asyncio.run(create())"
-- Or set ADMIN_USERNAME / ADMIN_PASSWORD env vars and use the init script.

CREATE TABLE IF NOT EXISTS subscriptions (
    id           SERIAL PRIMARY KEY,
    owner        VARCHAR(64) NOT NULL,
    name         VARCHAR(128) NOT NULL,
    webhook_url  VARCHAR(512),
    min_severity VARCHAR(16) DEFAULT 'high',
    event_types  JSON DEFAULT '[]',
    sources      JSON DEFAULT '[]',
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_subs_owner ON subscriptions (owner);
