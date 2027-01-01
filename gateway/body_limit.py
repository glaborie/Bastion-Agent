"""Bounded HTTP request-body reading shared by the raw MCP surface and chat routes."""

from __future__ import annotations

from typing import Final

import anyio
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: The chat routes accept at most one MiB of JSON; MAX_TOTAL_CHARS is 64 KiB.
MAX_CHAT_BODY_BYTES: Final[int] = 1024 * 1024
CHAT_BODY_READ_TIMEOUT_SECONDS: Final[float] = 10.0
_CHAT_PATHS: Final[frozenset[str]] = frozenset({"/v1/chat", "/v1/chat/completions"})
_COMPAT_PATH: Final[str] = "/v1/chat/completions"


class BodyTooLarge(Exception):
    """The request declared or produced a body over its byte ceiling."""


class BodyReadTimeout(Exception):
    """The client did not finish sending its declared request body in time."""


def content_length(scope: Scope) -> int | None:
    """The declared body size, so an oversized POST is refused before reading."""
    raw = Headers(scope=scope).get("content-length")
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


async def _collect_body(
    receive: Receive, declared: int | None, max_bytes: int
) -> tuple[list[Message], bytes]:
    if declared is not None and declared > max_bytes:
        raise BodyTooLarge
    messages: list[Message] = []
    body = bytearray()
    while True:
        message = await receive()
        messages.append(message)
        body += message.get("body", b"")
        if len(body) > max_bytes:
            raise BodyTooLarge
        if not message.get("more_body", False):
            return messages, bytes(body)


async def _read_with_timeout(
    receive: Receive,
    declared: int | None,
    max_bytes: int,
    timeout_seconds: float | None,
) -> tuple[list[Message], bytes]:
    if timeout_seconds is None:
        return await _collect_body(receive, declared, max_bytes)
    with anyio.fail_after(timeout_seconds):
        return await _collect_body(receive, declared, max_bytes)


async def read_bounded_body(
    receive: Receive,
    declared: int | None,
    *,
    max_bytes: int,
    timeout_seconds: float | None = None,
) -> tuple[list[Message], bytes]:
    """Buffer one bounded HTTP request body so it can be inspected and replayed."""
    try:
        return await _read_with_timeout(receive, declared, max_bytes, timeout_seconds)
    except TimeoutError as exc:
        raise BodyReadTimeout from exc


def replay_body(messages: list[Message], fallback: Receive | None = None) -> Receive:
    """A ``receive`` that yields the buffered body, then delegates to ``fallback``."""
    queue = list(messages)

    async def receive() -> Message:
        if queue:
            return queue.pop(0)
        if fallback is not None:
            return await fallback()
        return {"type": "http.disconnect"}

    return receive


async def _noop_receive() -> Message:
    return {"type": "http.disconnect"}


class ChatBodyLimitMiddleware:
    """Bound chat request bodies before FastAPI parses or buffers them."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        max_bytes: int = MAX_CHAT_BODY_BYTES,
        timeout_seconds: float = CHAT_BODY_READ_TIMEOUT_SECONDS,
        paths: frozenset[str] = _CHAT_PATHS,
    ) -> None:
        self.app = app
        self._max_bytes = max_bytes
        self._timeout_seconds = timeout_seconds
        self._paths = paths

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("path") not in self._paths:
            await self.app(scope, receive, send)
            return
        try:
            messages, _body = await read_bounded_body(
                receive,
                content_length(scope),
                max_bytes=self._max_bytes,
                timeout_seconds=self._timeout_seconds,
            )
        except BodyTooLarge:
            await self._refuse(scope, send, 413, "request body too large")
            return
        except BodyReadTimeout:
            await self._refuse(scope, send, 408, "request body read timed out")
            return
        await self.app(scope, replay_body(messages, receive), send)

    async def _refuse(self, scope: Scope, send: Send, status: int, detail: str) -> None:
        if scope.get("path") == _COMPAT_PATH:
            payload: dict[str, object] = {
                "error": {
                    "message": detail,
                    "type": "invalid_request_error",
                    "code": "request_too_large" if status == 413 else "request_timeout",
                }
            }
        else:
            payload = {"detail": detail}
        await JSONResponse(payload, status_code=status)(scope, _noop_receive, send)
