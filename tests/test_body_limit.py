"""Bounded chat request-body middleware tests (issue #195)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gateway.body_limit import ChatBodyLimitMiddleware


def _scope(path: str, content_length: int | None = None) -> Scope:
    headers: list[tuple[bytes, bytes]] = []
    if content_length is not None:
        headers.append((b"content-length", str(content_length).encode()))
    return {
        "type": "http",
        "method": "POST",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers,
        "http_version": "1.1",
        "scheme": "http",
        "server": ("testserver", 80),
        "client": ("testclient", 12345),
        "root_path": "",
    }


def _chunks_receive(chunks: list[bytes], *, stall: bool = False) -> Receive:
    items: list[Message] = [
        {
            "type": "http.request",
            "body": chunk,
            "more_body": index < len(chunks) - 1 or stall,
        }
        for index, chunk in enumerate(chunks)
    ]

    async def receive() -> Message:
        if items:
            return items.pop(0)
        if stall:
            await asyncio.sleep(5)
        return {"type": "http.disconnect"}

    return receive


def _ok_app(seen: bytearray | None = None, called: list[bool] | None = None) -> ASGIApp:
    async def app(_scope: Scope, receive: Receive, send: Send) -> None:
        if called is not None:
            called.append(True)
        while True:
            message = await receive()
            if seen is not None:
                seen.extend(message.get("body", b""))
            if not message.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    return app


def _forbidden_app(called: list[bool]) -> ASGIApp:
    async def app(_scope: Scope, _receive: Receive, _send: Send) -> None:
        called.append(True)
        raise AssertionError("the bounded reader should have refused the request")

    return app


async def _drive(
    middleware: ChatBodyLimitMiddleware, scope: Scope, receive: Receive
) -> tuple[int, dict[str, Any]]:
    sent: list[Message] = []

    async def send(message: Message) -> None:
        sent.append(message)

    await middleware(scope, receive, send)
    status = next(message["status"] for message in sent if message["type"] == "http.response.start")
    body = b"".join(
        message.get("body", b"") for message in sent if message["type"] == "http.response.body"
    )
    payload = json.loads(body) if body and body != b"ok" else {}
    return int(status), payload


async def test_an_oversized_declared_body_is_refused_before_reading() -> None:
    called: list[bool] = []
    middleware = ChatBodyLimitMiddleware(_forbidden_app(called), max_bytes=8, timeout_seconds=1.0)
    status, body = await _drive(
        middleware,
        _scope("/v1/chat/completions", content_length=9),
        _chunks_receive([b"123456789"]),
    )

    assert status == 413
    assert body["error"]["code"] == "request_too_large"
    assert not called


async def test_streamed_body_over_the_cap_is_refused() -> None:
    called: list[bool] = []
    middleware = ChatBodyLimitMiddleware(_forbidden_app(called), max_bytes=8, timeout_seconds=1.0)
    status, body = await _drive(
        middleware,
        _scope("/v1/chat"),
        _chunks_receive([b"12345", b"6789"]),
    )

    assert status == 413
    assert body == {"detail": "request body too large"}
    assert not called


async def test_incomplete_body_times_out_with_408() -> None:
    called: list[bool] = []
    middleware = ChatBodyLimitMiddleware(_forbidden_app(called), max_bytes=8, timeout_seconds=0.02)
    status, body = await _drive(
        middleware,
        _scope("/v1/chat/completions", content_length=4),
        _chunks_receive([b"123"], stall=True),
    )

    assert status == 408
    assert body["error"]["code"] == "request_timeout"
    assert not called


async def test_body_under_the_cap_is_replayed_to_the_app() -> None:
    seen = bytearray()
    middleware = ChatBodyLimitMiddleware(_ok_app(seen), max_bytes=8, timeout_seconds=1.0)
    status, _body = await _drive(
        middleware,
        _scope("/v1/chat"),
        _chunks_receive([b"1234", b"5678"]),
    )

    assert status == 200
    assert bytes(seen) == b"12345678"


async def test_non_chat_paths_are_not_intercepted() -> None:
    called: list[bool] = []
    middleware = ChatBodyLimitMiddleware(_ok_app(called=called), max_bytes=1, timeout_seconds=0.02)
    status, _body = await _drive(
        middleware,
        _scope("/v1/models", content_length=999),
        _chunks_receive([b"x"]),
    )

    assert status == 200
    assert called == [True]
