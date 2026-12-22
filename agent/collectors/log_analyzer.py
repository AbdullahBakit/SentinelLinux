"""
FG-3: Gerçek Zamanlı SSH Brute-Force ve Yetki Yükseltme (Privilege Escalation) Analizörü.
/var/log/auth.log dosyasını inode takibiyle (log rotation uyumlu) izler;
kayan zaman penceresi (sliding window) algoritması ile kaba kuvvet saldırılarını yakalar.
"""
import os
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional

SSH_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F\.:]+)"
)
SSH_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F\.:]+)"
)
SUDO_FAIL_RE = re.compile(
    r"sudo:\s*(?:(?P<actor>\S+)\s*:.*NOT in sudoers|.*authentication failure.*user=(?P<user>\S+))"
)


class AuthLogAnalyzer:
    def __init__(
        self,
        agent_id: str,
        log_path: str = "/var/log/auth.log",
        threshold: int = 5,
        window_sec: int = 60,
        start_at_end: bool = True,
    ) -> None:
        self.agent_id = agent_id
        self.log_path = log_path
        self.threshold = threshold
        self.window_sec = window_sec

        self._file = None
        self._inode: Optional[int] = None
        self._attempts: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_alerted: Dict[str, float] = {}
        self._open_log(start_at_end=start_at_end)

    def _open_log(self, start_at_end: bool = True) -> None:
        if not os.path.exists(self.log_path):
            return
        try:
            st = os.stat(self.log_path)
            self._file = open(self.log_path, "r", encoding="utf-8", errors="replace")
            self._inode = st.st_ino
            if start_at_end:
                self._file.seek(0, os.SEEK_END)
        except OSError:
            self._file = None

    def _check_rotation(self) -> None:
        if not os.path.exists(self.log_path):
            return
        try:
            st = os.stat(self.log_path)
            if self._file is None or self._inode != st.st_ino:
                if self._file:
                    self._file.close()
                self._open_log(start_at_end=False)
        except OSError:
            pass

    def analyze_line(self, line: str, now_ts: Optional[float] = None) -> Optional[Dict]:
        now = now_ts if now_ts is not None else time.time()

        # 1. SSH Başarısız Parola / Geçersiz Kullanıcı
        m = SSH_FAILED_RE.search(line) or SSH_INVALID_USER_RE.search(line)
        if m:
            ip = m.group("ip")
            user = m.group("user")
            dq = self._attempts[ip]
            dq.append(now)
            # Zaman penceresi dışındaki eski denemeleri temizle
            while dq and (now - dq[0]) > self.window_sec:
                dq.popleft()

            if len(dq) >= self.threshold:
                last = self._last_alerted.get(ip, 0.0)
                if (now - last) >= self.window_sec:
                    self._last_alerted[ip] = now
                    return {
                        "type": "security_event",
                        "agent_id": self.agent_id,
                        "event_type": "SSH_BRUTE_FORCE",
                        "severity": "HIGH",
                        "source_ip": ip,
                        "target_path": self.log_path,
                        "details": {
                            "failed_attempts": len(dq),
                            "window_seconds": self.window_sec,
                            "target_user": user,
                        },
                        "detected_at": datetime.now(timezone.utc).isoformat(),
                    }
            return None

        # 2. Yetki Yükseltme (sudo) İhlali
        m_sudo = SUDO_FAIL_RE.search(line)
        if m_sudo:
            actor = m_sudo.group("user") or m_sudo.group("actor") or "unknown"
            return {
                "type": "security_event",
                "agent_id": self.agent_id,
                "event_type": "PRIVILEGE_ESCALATION_ATTEMPT",
                "severity": "HIGH",
                "source_ip": None,
                "target_path": self.log_path,
                "details": {
                    "actor": actor,
                    "raw_excerpt": line.strip()[:180],
                },
                "detected_at": datetime.now(timezone.utc).isoformat(),
            }
        return None

    def poll_new_lines(self) -> List[Dict]:
        self._check_rotation()
        if not self._file:
            return []
        alerts: List[Dict] = []
        while True:
            line = self._file.readline()
            if not line:
                break
            event = self.analyze_line(line)
            if event:
                alerts.append(event)
        return alerts

    def close(self) -> None:
        if self._file:
            self._file.close()
            self._file = None
