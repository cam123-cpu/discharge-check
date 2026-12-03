"""Request-size and request-rate limits."""
from __future__ import annotations

import threading
import time

from starlette.exceptions import HTTPException


class BodyTooLarge(HTTPException):
    def __init__(self):
        super().__init__(status_code=413)


class BodySizeLimitMiddleware:
    """Rejects request bodies over max_bytes before anything parses them.

    A declared Content-Length over the cap is refused at once, without reading
    the body. Bodies without one (chunked) are counted as they stream in and
    cut off as soon as they pass the cap. This runs before routing and
    authentication, so an anonymous client cannot make the server spool a
    large upload to disk. Put the same cap on the reverse proxy
    (client_max_body_size) as well."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None:
            try:
                too_big = int(declared) > self.max_bytes
            except ValueError:
                too_big = True
            if too_big:
                await _send_413(send)
                return

        received = 0
        started = False

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLarge()
            return message

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except BodyTooLarge:
            if not started:
                await _send_413(send)


async def _send_413(send) -> None:
    body = b"The upload is too large."
    await send({"type": "http.response.start", "status": 413, "headers": [
        (b"content-type", b"text/plain; charset=utf-8"),
        (b"content-length", str(len(body)).encode()),
        (b"connection", b"close"),
    ]})
    await send({"type": "http.response.body", "body": body})


class RateLimiter:
    """Per-user token buckets, one per action. In memory, so the limit is per
    process: with several workers each one allows the full rate."""

    def __init__(self, per_minute: dict[str, int]):
        # A user may burst up to one minute's allowance, then refills steadily.
        self.rates = {action: max(1, n) for action, n in per_minute.items()}
        self._buckets: dict[tuple[int, str], tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, user_id: int, action: str) -> bool:
        capacity = float(self.rates[action])
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get((user_id, action), (capacity, now))
            tokens = min(capacity, tokens + (now - last) * capacity / 60.0)
            if tokens < 1.0:
                self._buckets[(user_id, action)] = (tokens, now)
                return False
            self._buckets[(user_id, action)] = (tokens - 1.0, now)
            return True
