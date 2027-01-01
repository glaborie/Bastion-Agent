"""Shared route-gate state against a live Redis (ADR-004, issue #179).

The in-process gate is covered in ``test_routing_client.py``; these tests prove
two clients sharing Redis see one bulkhead and one breaker, like two gateway
replicas do.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from collections.abc import AsyncIterator
from typing import Final

import httpx
import pytest
import pytest_asyncio
from redis.asyncio import Redis

from agent.routing.client import (
    BreakerOpenError,
    ChatMessage,
    OmniRouteClient,
    RouteBusyError,
    UpstreamError,
)
from tests.test_routing_client import GatedTransport, completion_payload

REDIS_TEST_URL: Final[str] = os.getenv("REDIS_TEST_URL", "")
requires_redis = pytest.mark.skipif(
    not REDIS_TEST_URL,
    reason="REDIS_TEST_URL is not set",
)
pytestmark = [pytest.mark.redis_integration, requires_redis]


@pytest_asyncio.fixture
async def gate_env() -> AsyncIterator[tuple[Redis, str]]:
    redis = Redis.from_url(REDIS_TEST_URL, decode_responses=True)
    alias = f"route-test-{uuid.uuid4().hex}"
    try:
        yield redis, alias
    finally:
        await redis.delete(
            f"route:gate:{alias}:inflight",
            f"route:gate:{alias}:breaker",
        )
        await redis.aclose()


async def test_two_clients_share_one_bulkhead(gate_env: tuple[Redis, str]) -> None:
    redis, alias = gate_env
    transport = GatedTransport()
    http = httpx.AsyncClient(transport=transport)
    first = OmniRouteClient(
        base_url="http://omniroute:20128",
        api_key="sk-test",
        max_concurrency=1,
        client=http,
        redis=redis,
    )
    second = OmniRouteClient(
        base_url="http://omniroute:20128",
        api_key="sk-test",
        max_concurrency=1,
        client=http,
        redis=redis,
    )
    held = asyncio.create_task(first.chat_completion([ChatMessage("user", "hi")], model=alias))
    await transport.entered.wait()
    try:
        with pytest.raises(RouteBusyError):
            await second.chat_completion([ChatMessage("user", "hi")], model=alias)
        transport.release.set()
        await held
        assert transport.calls == 1
        await second.chat_completion([ChatMessage("user", "hi")], model=alias)
        assert transport.calls == 2
    finally:
        transport.release.set()
        await http.aclose()


async def test_two_clients_share_one_breaker(gate_env: tuple[Redis, str]) -> None:
    redis, alias = gate_env
    status = {"code": 503}
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if status["code"] >= 400:
            return httpx.Response(status["code"], json={"error": "busy"})
        return httpx.Response(200, json=completion_payload())

    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    first = OmniRouteClient(
        base_url="http://omniroute:20128",
        api_key="sk-test",
        max_retries=0,
        breaker_failure_threshold=2,
        breaker_cooldown_seconds=0.2,
        client=http,
        redis=redis,
    )
    second = OmniRouteClient(
        base_url="http://omniroute:20128",
        api_key="sk-test",
        max_retries=0,
        breaker_failure_threshold=2,
        breaker_cooldown_seconds=0.2,
        client=http,
        redis=redis,
    )
    try:
        for _ in range(2):
            with pytest.raises(UpstreamError):
                await first.chat_completion([ChatMessage("user", "hi")], model=alias)
        assert calls["n"] == 2
        with pytest.raises(BreakerOpenError):
            await second.chat_completion([ChatMessage("user", "hi")], model=alias)
        assert calls["n"] == 2
        await asyncio.sleep(0.25)
        status["code"] = 200
        completion = await second.chat_completion([ChatMessage("user", "hi")], model=alias)
        assert completion.content == "hello"
        assert calls["n"] == 3
        await first.chat_completion([ChatMessage("user", "hi")], model=alias)
        assert calls["n"] == 4
    finally:
        await http.aclose()
