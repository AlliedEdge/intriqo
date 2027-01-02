"""Bounded process-local admission before JSON parsing; no evidence truncation."""

import logging
from collections import deque
from time import monotonic

from anyio import fail_after
from fastapi.responses import JSONResponse
from jose import JWTError

from intriqo.auth.tokens import decode_access_token


class AdmissionMiddleware:
    def __init__(self, app, settings):
        self.app, self.settings = app, settings
        self.active = 0
        self.windows = {}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        settings = self.settings
        headers = dict(scope.get("headers", []))

        async def reject(code, message):
            response = JSONResponse(
                {"error": {"code": "ADMISSION_REJECTED", "message": message}}, status_code=code
            )
            await response(scope, receive, send)

        if settings.app_env == "production" and any(
            k in headers
            for k in (b"forwarded", b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host")
        ):
            return await reject(400, "Forwarding headers are not accepted")
        if self.active >= settings.request_concurrency:
            return await reject(503, "Request capacity exhausted")
        key = "peer:" + str(scope.get("client", ("unknown",))[0])
        authorization = headers.get(b"authorization", b"")
        if authorization.startswith(b"Bearer "):
            try:
                claims = decode_access_token(authorization[7:].decode("ascii"))
                key = "identity:" + claims["sub"]
            except (JWTError, UnicodeError, ValueError):
                pass
        now = monotonic()
        # Reap expired buckets; never evict live buckets to admit attacker-selected keys.
        for old in list(self.windows):
            if self.windows[old][-1] <= now - 60:
                del self.windows[old]
        if key not in self.windows and len(self.windows) >= 4096:
            return await reject(429, "Admission identity capacity exhausted")
        times = self.windows.setdefault(key, deque())
        while times and times[0] <= now - 60:
            times.popleft()
        if len(times) >= settings.request_rate_per_minute:
            return await reject(429, "Request rate exceeded")
        times.append(now)
        try:
            if int(headers.get(b"content-length", b"0")) < 0:
                return await reject(400, "Invalid Content-Length")
            if int(headers.get(b"content-length", b"0")) > settings.request_body_max_bytes:
                return await reject(413, "Request body too large")
        except ValueError:
            return await reject(400, "Invalid Content-Length")
        self.active += 1
        try:
            body = bytearray()
            try:
                with fail_after(settings.request_body_timeout_seconds):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        chunk = message.get("body", b"")
                        if len(body) + len(chunk) > settings.request_body_max_bytes:
                            return await reject(413, "Request body too large")
                        body.extend(chunk)
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                return await reject(408, "Request body timeout")
            delivered = False

            async def buffered_receive():
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}
                return await receive()

            response_started = False

            async def tracked_send(message):
                nonlocal response_started
                if message["type"] == "http.response.start":
                    response_started = True
                await send(message)

            try:
                await self.app(scope, buffered_receive, tracked_send)
            except Exception as exc:
                # Do not let ASGI-server traceback logging expose SQL/evidence values.
                logging.getLogger("intriqo.api").error("Request failed (%s)", type(exc).__name__)
                if not response_started:
                    await reject(500, "An unexpected error occurred")
        finally:
            self.active -= 1
