"""
FG-2: Linux inotify Çekirdek API Tabanlı Dosya Bütünlüğü İzleyici (FIM).
Döngüyle sürekli tarama (polling) yerine olay güdümlü (event-driven)
çekirdek bildirimlerini ctypes/libc üzerinden doğrudan kullanır (Risk R1 önlemi).
"""
import ctypes
import ctypes.util
import hashlib
import os
import select
import struct
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

# Linux inotify sabitleri (<sys/inotify.h>)
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_NONBLOCK = 0x00000800

WATCH_MASK = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF

MASK_LABELS = {
    IN_MODIFY: "IN_MODIFY",
    IN_ATTRIB: "IN_ATTRIB",
    IN_CLOSE_WRITE: "IN_CLOSE_WRITE",
    IN_MOVED_FROM: "IN_MOVED_FROM",
    IN_MOVED_TO: "IN_MOVED_TO",
    IN_DELETE_SELF: "IN_DELETE_SELF",
    IN_MOVE_SELF: "IN_MOVE_SELF",
}


class InotifyFIMWatcher:
    def __init__(self, agent_id: str, target_paths: List[str]) -> None:
        self.agent_id = agent_id
        self.target_paths = target_paths
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self._libc = ctypes.CDLL(libc_name, use_errno=True)
        self._fd = self._libc.inotify_init1(IN_NONBLOCK)
        if self._fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, f"inotify_init1 başarısız: {os.strerror(err)}")

        self._wd_to_path: Dict[int, str] = {}
        self._hashes: Dict[str, Optional[str]] = {}
        self._register_watches()

    @staticmethod
    def compute_sha256(path: str) -> Optional[str]:
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return None

    def _register_watches(self) -> None:
        for path in self.target_paths:
            if not os.path.exists(path):
                continue
            wd = self._libc.inotify_add_watch(self._fd, path.encode("utf-8"), WATCH_MASK)
            if wd >= 0:
                self._wd_to_path[wd] = path
                self._hashes[path] = self.compute_sha256(path)

    @staticmethod
    def _decode_mask(mask: int) -> List[str]:
        return [name for bit, name in MASK_LABELS.items() if mask & bit]

    def poll_events(self, timeout_sec: float = 0.2) -> List[Dict]:
        """Çekirdekten gelen inotify olaylarını okur ve SHA-256 doğrulaması yapar."""
        alerts: List[Dict] = []
        ready, _, _ = select.select([self._fd], [], [], timeout_sec)
        if not ready:
            return alerts

        data = os.read(self._fd, 4096)
        offset = 0
        header_fmt = "iIII"
        header_size = struct.calcsize(header_fmt)

        while offset + header_size <= len(data):
            wd, mask, cookie, name_len = struct.unpack_from(header_fmt, data, offset)
            offset += header_size + name_len
            path = self._wd_to_path.get(wd)
            if not path:
                continue

            old_hash = self._hashes.get(path)
            new_hash = self.compute_sha256(path)
            flags = self._decode_mask(mask)

            # İçerik değişimi, yetki değişimi veya silme tespitinde alarm üret
            if new_hash != old_hash or (mask & (IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF)):
                self._hashes[path] = new_hash
                alerts.append({
                    "type": "security_event",
                    "agent_id": self.agent_id,
                    "event_type": "FIM_INTEGRITY_VIOLATION",
                    "severity": "CRITICAL",
                    "source_ip": None,
                    "target_path": path,
                    "details": {
                        "inotify_flags": flags,
                        "old_sha256": old_hash,
                        "new_sha256": new_hash,
                    },
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                })
        return alerts

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1
