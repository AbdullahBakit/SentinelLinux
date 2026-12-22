"""SQLAlchemy ORM Modelleri (database/init.sql ile birebir uyumlu)."""
from sqlalchemy import Column, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import declarative_base
from sqlalchemy.sql import func

Base = declarative_base()


class Agent(Base):
    __tablename__ = "agents"
    id = Column(UUID(as_uuid=True), primary_key=True)
    agent_code = Column(String(64), unique=True, nullable=False)
    hostname = Column(String(128), nullable=False)
    ip_address = Column(INET, nullable=False)
    os_version = Column(String(128))
    status = Column(String(16), default="ONLINE")
    last_seen = Column(DateTime(timezone=True), server_default=func.now())


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_id = Column(UUID(as_uuid=True), ForeignKey("agents.id"), nullable=False)
    event_type = Column(String(48), nullable=False)
    severity = Column(String(16), nullable=False)
    source_ip = Column(INET)
    target_path = Column(Text)
    details = Column(JSONB, default=dict)
    detected_at = Column(DateTime(timezone=True), server_default=func.now())
