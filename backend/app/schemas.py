"""SentinelLinux FastAPI Pydantic Şemaları (İP 4 Başlangıç)."""
from typing import Any, Dict, Optional
from pydantic import BaseModel, Field


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class BanRequest(BaseModel):
    agent_id: str
    ip_address: str
    reason: str = Field(default="SSH Brute-Force / Manuel Müdahale")


class WhitelistCreate(BaseModel):
    ip_cidr: str
    description: str


class EventResponse(BaseModel):
    agent_id: str
    event_type: str
    severity: str
    source_ip: Optional[str] = None
    target_path: Optional[str] = None
    details: Dict[str, Any] = {}
    detected_at: str
