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
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def publish(self, event: dict[str, Any]) -> None:
        """Non-blocking: a slow subscriber drops its oldest events instead of slowing requests."""
        for queue in list(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    async def serve(self, websocket: WebSocket) -> None:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=_QUEUE_SIZE)
        self._subscribers.add(queue)
        try:
            await websocket.send_json({"type": "hello", "subscribers": self.subscriber_count})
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
            self._subscribers.discard(queue)

    @staticmethod
    async def _drain_client(websocket: WebSocket) -> None:
        # We do not expect client messages; reading lets us notice disconnects promptly.
        while True:
            message = await websocket.receive()
            if message.get("type") == "websocket.disconnect":
                return
