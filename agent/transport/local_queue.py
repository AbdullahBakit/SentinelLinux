"""
Risk R3 Önlemi: Sunucu bağlantısı koptuğunda kritik güvenlik olaylarını
yerel SQLite kuyruğunda tutar ve bağlantı sağlandığında yeniden gönderir.
"""
import json
import sqlite3
from typing import Dict, List, Tuple


class LocalEventQueue:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(self.db_path)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payload TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        self._conn.commit()

    def enqueue(self, event: Dict) -> None:
        self._conn.execute(
            "INSERT INTO pending_events (payload) VALUES (?)",
            (json.dumps(event, ensure_ascii=False),),
        )
        self._conn.commit()

    def fetch_batch(self, limit: int = 50) -> List[Tuple[int, Dict]]:
        cur = self._conn.execute(
            "SELECT id, payload FROM pending_events ORDER BY id ASC LIMIT ?",
            (limit,),
        )
        return [(row[0], json.loads(row[1])) for row in cur.fetchall()]

    def acknowledge(self, row_ids: List[int]) -> None:
        if not row_ids:
            return
        placeholders = ",".join("?" for _ in row_ids)
        self._conn.execute(
            f"DELETE FROM pending_events WHERE id IN ({placeholders})",
            row_ids,
        )
        self._conn.commit()

    def count(self) -> int:
        cur = self._conn.execute("SELECT COUNT(*) FROM pending_events")
        return int(cur.fetchone()[0])

    def close(self) -> None:
        self._conn.close()
