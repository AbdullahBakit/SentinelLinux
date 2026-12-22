-- ============================================================================
-- SentinelLinux Veritabanı Şeması (İP 2 Çıktısı)
-- PostgreSQL 16 + TimescaleDB Hypertable
-- Tarih: 22 Kasım 2026
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS timescaledb;
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Sistem Yöneticileri (users)
CREATE TABLE IF NOT EXISTS users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(64) UNIQUE NOT NULL,
    password_hash   TEXT NOT NULL,
    role            VARCHAR(16) NOT NULL DEFAULT 'admin' CHECK (role IN ('admin', 'viewer')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. İzlenen Linux Sunucu Ajanları (agents)
CREATE TABLE IF NOT EXISTS agents (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    agent_code      VARCHAR(64) UNIQUE NOT NULL,
    hostname        VARCHAR(128) NOT NULL,
    ip_address      INET NOT NULL,
    os_version      VARCHAR(128),
    status          VARCHAR(16) NOT NULL DEFAULT 'ONLINE' CHECK (status IN ('ONLINE', 'OFFLINE', 'DEGRADED')),
    last_seen       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Zaman Serisi Sistem Telemetrisi (TimescaleDB Hypertable - FG-5)
CREATE TABLE IF NOT EXISTS system_telemetry (
    recorded_at     TIMESTAMPTZ NOT NULL,
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    cpu_percent     REAL NOT NULL,
    ram_used_mb     REAL NOT NULL,
    ram_total_mb    REAL NOT NULL,
    disk_read_kbps  REAL NOT NULL DEFAULT 0,
    disk_write_kbps REAL NOT NULL DEFAULT 0,
    net_rx_kbps     REAL NOT NULL DEFAULT 0,
    net_tx_kbps     REAL NOT NULL DEFAULT 0,
    active_sockets  INTEGER NOT NULL DEFAULT 0
);

SELECT create_hypertable('system_telemetry', 'recorded_at', if_not_exists => TRUE);
CREATE INDEX IF NOT EXISTS idx_telemetry_agent_time ON system_telemetry (agent_id, recorded_at DESC);

-- 4. Güvenlik ve Anomali Olayları (security_events - FG-2, FG-3)
CREATE TABLE IF NOT EXISTS security_events (
    id              BIGSERIAL PRIMARY KEY,
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    event_type      VARCHAR(48) NOT NULL, -- FIM_MODIFIED, SSH_BRUTE_FORCE, PRIV_ESC
    severity        VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    source_ip       INET,
    target_path     TEXT,
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_events_agent_time ON security_events (agent_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events (severity, detected_at DESC);

-- 5. Aktif Savunma / Karantina Kuralları (quarantine_rules - FG-6)
CREATE TABLE IF NOT EXISTS quarantine_rules (
    id              BIGSERIAL PRIMARY KEY,
    agent_id        UUID NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    created_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ip_address      INET NOT NULL,
    reason          TEXT,
    status          VARCHAR(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPLIED', 'REVOKED', 'FAILED')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_quarantine_active ON quarantine_rules (agent_id, status);

-- 6. Beyaz Liste Koruması (whitelist_entries - Risk R2 Lockout Önlemi)
CREATE TABLE IF NOT EXISTS whitelist_entries (
    id              SERIAL PRIMARY KEY,
    created_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ip_cidr         CIDR UNIQUE NOT NULL,
    description     TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Varsayılan koruma kayıtları (Yönetici kilitlenmesini önlemek için)
INSERT INTO whitelist_entries (ip_cidr, description)
VALUES
    ('127.0.0.1/32', 'Localhost IPv4 koruma'),
    ('::1/128', 'Localhost IPv6 koruma'),
    ('10.0.0.0/8', 'Özel yerel yönetim ağı (varsayılan koruma)')
ON CONFLICT (ip_cidr) DO NOTHING;
