"""SentinelLinux Ajan Yapılandırma Modülü."""
import os
import socket
from dataclasses import dataclass, field
from typing import List


@dataclass
class AgentConfig:
    agent_id: str = os.getenv("SENTINEL_AGENT_ID", socket.gethostname())
    server_ws_url: str = os.getenv("SENTINEL_WS_URL", "ws://127.0.0.1:8000/ws/agent")
    jwt_token: str = os.getenv("SENTINEL_AGENT_TOKEN", "dev-agent-token")
    poll_interval_sec: float = float(os.getenv("SENTINEL_POLL_INTERVAL", "2.0"))

    # FG-2: İzlenecek kritik sistem dosyaları
    fim_targets: List[str] = field(default_factory=lambda: [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
    ])

    # FG-3: SSH / Auth log yolu ve kaba kuvvet eşiği
    auth_log_path: str = os.getenv("SENTINEL_AUTH_LOG", "/var/log/auth.log")
    brute_force_threshold: int = int(os.getenv("SENTINEL_BF_THRESHOLD", "5"))
    brute_force_window_sec: int = int(os.getenv("SENTINEL_BF_WINDOW", "60"))

    # Risk R3: Bağlantı kesintisinde yerel SQLite kuyruk dosyası
    queue_db_path: str = os.getenv("SENTINEL_QUEUE_DB", "/tmp/sentinellinux_queue.db")
