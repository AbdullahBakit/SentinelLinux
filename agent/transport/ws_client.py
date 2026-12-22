"""
İP 4 Hazırlık: Merkezi FastAPI Sunucusuna WebSocket (WSS/JWT) İstemcisi.
"""
import json
from typing import Dict
from agent.transport.local_queue import LocalEventQueue


class AgentTransport:
    def __init__(self, ws_url: str, agent_id: str, token: str, queue: LocalEventQueue, local_only: bool = False) -> None:
        self.ws_url = f"{ws_url.rstrip('/')}/{agent_id}?token={token}"
        self.queue = queue
        self.local_only = local_only
        self._ws = None

    def send(self, payload: Dict) -> bool:
        if self.local_only:
            print(json.dumps(payload, ensure_ascii=False))
            return True

        # Bağlantı mevcut değilse yerel kuyruğa tamponla (Risk R3)
        try:
            import websockets.sync.client as ws_sync  # opsiyonel bağımlılık
            if self._ws is None:
                self._ws = ws_sync.connect(self.ws_url, open_timeout=2)
            # Önce bekleyen kuyruğu boşalt
            pending = self.queue.fetch_batch(limit=20)
            if pending:
                sent_ids = []
                for row_id, item in pending:
                    self._ws.send(json.dumps(item, ensure_ascii=False))
                    sent_ids.append(row_id)
                self.queue.acknowledge(sent_ids)

            self._ws.send(json.dumps(payload, ensure_ascii=False))
            return True
        except Exception:
            self._ws = None
            if payload.get("type") == "security_event":
                self.queue.enqueue(payload)
            return False
