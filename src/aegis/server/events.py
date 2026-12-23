"""Fan-out of gateway events to dashboard connections."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any


class EventHub:
    """Bridges the gateway's threads to asyncio. Slow readers lose old events, never block a call."""

    def __init__(self) -> None:
        self._clients: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[str]]] = set()

    def publish(self, kind: str, data: dict[str, Any]) -> None:
        message = f"event: {kind}\ndata: {json.dumps(data)}\n\n"
        for loop, queue in list(self._clients):
            try:
                loop.call_soon_threadsafe(self._offer, queue, message)
            except RuntimeError:  # the client's loop has closed
                self._clients.discard((loop, queue))

    @staticmethod
    def _offer(queue: asyncio.Queue[str], message: str) -> None:
        if queue.full():
            queue.get_nowait()
        queue.put_nowait(message)

    async def stream(self) -> AsyncIterator[str]:
        client = (asyncio.get_running_loop(), asyncio.Queue[str](maxsize=1000))
        self._clients.add(client)
        try:
            yield ": connected\n\n"
            while True:
                try:
                    yield await asyncio.wait_for(client[1].get(), timeout=15)
                except TimeoutError:
                    yield ": keep-alive\n\n"
        finally:
            self._clients.discard(client)
