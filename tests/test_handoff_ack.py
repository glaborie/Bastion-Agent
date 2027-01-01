"""Concurrent handoff acknowledgement integration test."""

from __future__ import annotations

import asyncio

from sqlalchemy.ext.asyncio import AsyncEngine

from tests.conftest import requires_database
from tests.test_dashboard import (
    BOB,
    _acknowledgements,
    _seed_handoff,
    dashboard_app,
    session_context,
)

pytestmark = requires_database


async def test_concurrent_acknowledgements_write_one_row(db_engine: AsyncEngine) -> None:
    await _seed_handoff(db_engine, "conv-race")
    async with dashboard_app(db_engine) as (client, state):
        state["context"] = session_context(BOB)
        path = "/api/handoffs/conv-race/acknowledge"
        responses = await asyncio.gather(
            *(client.post(path, headers={"X-CSRF-Token": "csrf-token"}) for _ in range(4))
        )
    assert [response.status_code for response in responses] == [200] * 4
    assert len(await _acknowledgements(db_engine)) == 1
