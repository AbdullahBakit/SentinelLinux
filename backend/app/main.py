"""
SentinelLinux Merkezi Sunucu (FastAPI + WebSockets + JWT + Whitelist Koruması).
İP 4 Başlangıç Prototipi (21-22 Aralık 2026).
"""
import ipaddress
import os
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Set

import jwt
from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.schemas import BanRequest, LoginRequest, TokenResponse, WhitelistCreate

JWT_SECRET = os.getenv("JWT_SECRET", "change-this-in-production-secret")
JWT_ALGO = "HS256"

app = FastAPI(
    title="SentinelLinux Merkezi API",
    version="0.4.0-ip4",
    description="Linux çekirdek telemetrisi, gerçek zamanlı saldırı yayını ve aktif savunma komuta sunucusu.",
)

security = HTTPBearer()


class ConnectionManager:
    """Ajan ve Mobil/Web istemciler arası WebSocket yayın yöneticisi (FG-4)."""

    def __init__(self) -> None:
        self.agents: Dict[str, WebSocket] = {}
        self.clients: Set[WebSocket] = set()
        self.recent_events: List[dict] = []
        self.latest_telemetry: Dict[str, dict] = {}
        self.whitelist_cidrs: List[str] = ["127.0.0.1/32", "::1/128", "10.0.0.0/8"]
        self.quarantine_list: List[dict] = []

    async def broadcast_to_clients(self, message: dict) -> None:
        dead = []
        for ws in self.clients:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    def is_whitelisted(self, ip_str: str) -> bool:
        """Risk R2: Yöneticinin kendi IP adresini engellemesini (Lockout) önler."""
        try:
            addr = ipaddress.ip_address(ip_str)
            return any(addr in ipaddress.ip_network(cidr, strict=False) for cidr in self.whitelist_cidrs)
        except ValueError:
            return False


manager = ConnectionManager()


def verify_jwt(creds: HTTPAuthorizationCredentials = Depends(security)) -> dict:
    try:
        return jwt.decode(creds.credentials, JWT_SECRET, algorithms=[JWT_ALGO])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Geçersiz veya süresi dolmuş JWT") from exc


@app.get("/health")
def health():
    return {
        "status": "ok",
        "connected_agents": list(manager.agents.keys()),
        "connected_clients": len(manager.clients),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/api/v1/auth/login", response_model=TokenResponse)
def login(body: LoginRequest):
    # İP 4 ilk kurulum test hesabı (tam sürümde DB bcrypt/argon2 doğrulamasına bağlanacak)
    if body.username != "admin" or body.password != "sentinel2026":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Hatalı kullanıcı adı veya parola")
    payload = {
        "sub": body.username,
        "role": "admin",
        "exp": datetime.now(timezone.utc) + timedelta(hours=8),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)
    return TokenResponse(access_token=token)


@app.get("/api/v1/agents")
def list_agents(_user=Depends(verify_jwt)):
    return {
        "agents": [
            {"agent_id": aid, "status": "ONLINE", "latest_telemetry": manager.latest_telemetry.get(aid)}
            for aid in manager.agents
        ]
    }


@app.get("/api/v1/events")
def list_events(_user=Depends(verify_jwt)):
    return {"count": len(manager.recent_events), "events": manager.recent_events[-50:]}


@app.get("/api/v1/whitelist")
def get_whitelist(_user=Depends(verify_jwt)):
    return {"whitelist": manager.whitelist_cidrs}


@app.post("/api/v1/whitelist")
def add_whitelist(item: WhitelistCreate, _user=Depends(verify_jwt)):
    ipaddress.ip_network(item.ip_cidr, strict=False)
    if item.ip_cidr not in manager.whitelist_cidrs:
        manager.whitelist_cidrs.append(item.ip_cidr)
    return {"status": "added", "ip_cidr": item.ip_cidr}


@app.post("/api/v1/firewall/ban")
async def ban_ip(req: BanRequest, _user=Depends(verify_jwt)):
    # Risk R2 kontrolü
    if manager.is_whitelisted(req.ip_address):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Lockout Koruması (R2): {req.ip_address} beyaz listede olduğu için engellenemez.",
        )

    command = {
        "type": "command",
        "action": "BAN_IP",
        "ip_address": req.ip_address,
        "reason": req.reason,
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }
    record = {"agent_id": req.agent_id, **command, "status": "PENDING"}

    ws = manager.agents.get(req.agent_id)
    if ws:
        await ws.send_json(command)
        record["status"] = "DISPATCHED"

    manager.quarantine_list.append(record)
    return record


@app.websocket("/ws/agent/{agent_id}")
async def agent_ws(websocket: WebSocket, agent_id: str):
    await websocket.accept()
    manager.agents[agent_id] = websocket
    try:
        while True:
            data = await websocket.receive_json()
            if data.get("type") == "telemetry":
                manager.latest_telemetry[agent_id] = data
            elif data.get("type") == "security_event":
                manager.recent_events.append(data)
            await manager.broadcast_to_clients(data)
    except WebSocketDisconnect:
        manager.agents.pop(agent_id, None)


@app.websocket("/ws/client/stream")
async def client_ws(websocket: WebSocket):
    await websocket.accept()
    manager.clients.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.clients.discard(websocket)
