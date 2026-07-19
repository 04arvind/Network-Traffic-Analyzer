from __future__ import annotations

import asyncio

from fastapi import WebSocket


class RealtimeHub:
    def __init__(self) -> None:
        self._queue: asyncio.Queue[dict[str, object]] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._clients: set[WebSocket] = set()

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._queue = asyncio.Queue(maxsize=1000)

    def publish(self, payload: dict[str, object]) -> None:
        if self._loop is None or self._queue is None:
            return
        self._loop.call_soon_threadsafe(self._enqueue, payload)

    def _enqueue(self, payload: dict[str, object]) -> None:
        if self._queue is None:
            return
        try:
            self._queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    async def broadcaster(self) -> None:
        if self._queue is None:
            return
        while True:
            payload = await self._queue.get()
            for websocket in list(self._clients):
                try:
                    await websocket.send_json(payload)
                except Exception:
                    self._clients.discard(websocket)

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._clients.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._clients.discard(websocket)
