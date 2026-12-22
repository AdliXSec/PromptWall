"""In-process fan-out of security events to WebSocket subscribers."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)

_QUEUE_SIZE = 200


class TelemetryHub:
    def __init__(self) -> None:
        # queue -> workspace it belongs to; events only reach their own workspace
        self._subscribers: dict[asyncio.Queue[dict[str, Any]], str] = {}

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def subscribers_for(self, tenant_id: str) -> int:
        return sum(1 for t in self._subscribers.values() if t == tenant_id)

    def publish(self, event: dict[str, Any], tenant_id: str = "default") -> None:
        """Non-blocking: a slow subscriber drops its oldest events instead of slowing requests."""
        for queue, owner in list(self._subscribers.items()):
            if owner != tenant_id:
                continue
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    async def serve(self, websocket: WebSocket, tenant_id: str = "default") -> None:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=_QUEUE_SIZE)
        self._subscribers[queue] = tenant_id
        try:
            await websocket.send_json({"type": "hello", "subscribers": self.subscribers_for(tenant_id)})
            receiver = asyncio.create_task(self._drain_client(websocket))
            try:
                while not receiver.done():
                    getter = asyncio.create_task(queue.get())
                    done, _ = await asyncio.wait({getter, receiver}, return_when=asyncio.FIRST_COMPLETED)
                    if getter in done:
                        await websocket.send_json(getter.result())
                    else:
                        getter.cancel()
            finally:
                receiver.cancel()
        except Exception:  # client went away mid-send
            logger.debug("telemetry subscriber disconnected", exc_info=True)
        finally:
            self._subscribers.pop(queue, None)

    @staticmethod
    async def _drain_client(websocket: WebSocket) -> None:
        # We do not expect client messages; reading lets us notice disconnects promptly.
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                return
