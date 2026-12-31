"""Thread-safe in-memory pub/sub event bus for real-time SSE monitoring.

Only genuine scan and history events are published — never synthetic data.
"""
from __future__ import annotations

import json
import queue
import threading
from datetime import datetime, timezone


class EventBus:
    def __init__(self, max_queue_size: int = 50):
        self._max_queue_size = max_queue_size
        self._subscribers: list[queue.Queue] = []
        self._lock = threading.Lock()

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=self._max_queue_size)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def publish(self, event_type: str, payload: dict) -> None:
        message = {
            "event": event_type,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "data": payload,
        }
        encoded = json.dumps(message)
        with self._lock:
            stale: list[queue.Queue] = []
            for q in self._subscribers:
                try:
                    q.put_nowait(encoded)
                except queue.Full:
                    stale.append(q)
            for q in stale:
                self._subscribers.remove(q)
