"""ARQ enqueue bridge for the gateway (ADR-010).

The gateway never executes a tool. When a ticket is approved it hands the
ticket id to the worker; if Redis is unavailable the approval still commits and
the worker's ``resume_approved_tickets_job`` cron sweep picks the ticket up.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from arq import create_pool
from arq.connections import ArqRedis

from agent.job_auth import (
    DEMO_JOB,
    RESUME_JOB,
    demo_job_fields,
    resume_job_fields,
    sign_job,
)
from db.redis import arq_redis_settings
from settings import get_settings

logger = logging.getLogger(__name__)

#: Fixed job-id prefix: approving twice cannot enqueue the same ticket twice.
_RESUME_JOB_PREFIX = "resume:"
#: One job per demo run id; a double-submitted form cannot start two runs.
_DEMO_JOB_PREFIX = "demo:"

_pool: ArqRedis | None = None
_pool_lock = asyncio.Lock()


async def get_arq_pool() -> ArqRedis:
    """Return the process-wide ARQ pool, creating it on first use."""
    global _pool
    async with _pool_lock:
        pool = _pool
        if pool is None:
            settings = get_settings()
            redis_settings = arq_redis_settings(settings)
            # Never let a dashboard request block on a dead Redis: fail fast and let
            # the worker's sweep do the work later.
            redis_settings.conn_timeout = int(settings.arq_connection_timeout_seconds)
            redis_settings.conn_retries = 0
            pool = await create_pool(redis_settings)
            _pool = pool
        return pool


async def enqueue_tool_resume(tenant_id: str, ticket_id: str) -> bool:
    """Ask the worker to execute an approved ticket.

    Returns ``True`` when the job was queued (or was already queued). A failure
    is logged and swallowed: the approval is already durable, and the cron sweep
    is the recovery path.
    """
    settings = get_settings()
    if not settings.tool_resume_auto_enqueue:
        return False
    try:
        pool = await get_arq_pool()
        await pool.enqueue_job(
            "resume_tool_job",
            ticket_id=ticket_id,
            tenant_id=tenant_id,
            **_mint(RESUME_JOB, resume_job_fields(ticket_id=ticket_id, tenant_id=tenant_id)),
            _job_id=f"{_RESUME_JOB_PREFIX}{tenant_id}:{ticket_id}",
            _queue_name=settings.arq_queue_name,
        )
    # An enqueue failure must never fail the approval response: the decision is
    # already durable and the worker sweep is the recovery path.
    except Exception:  # pylint: disable=broad-exception-caught
        logger.warning(
            "Could not enqueue approved ticket; the worker sweep will retry",
            extra={"ticket_id": ticket_id, "tenant_id": tenant_id},
        )
        return False
    return True


async def enqueue_demo_run(
    *,
    run_id: str,
    scenario_id: str,
    actor_id: str,
    tenant_id: str,
    roles: list[str],
    session_id: str,
) -> bool:
    """Ask the worker to execute one allow-listed demo scenario.

    Every argument is captured server-side from the authenticated session. The
    run record already exists in Redis, so ``False`` means the queue is down and
    the caller marks the run failed instead of leaving it queued forever.
    """
    settings = get_settings()
    fields = demo_job_fields(
        run_id=run_id,
        scenario_id=scenario_id,
        actor_id=actor_id,
        tenant_id=tenant_id,
        roles=roles,
        session_id=session_id,
    )
    try:
        pool = await get_arq_pool()
        await pool.enqueue_job(
            "run_demo_scenario_job",
            **fields,
            **_mint(DEMO_JOB, fields),
            _job_id=f"{_DEMO_JOB_PREFIX}{run_id}",
            _queue_name=settings.arq_queue_name,
        )
    except Exception:  # pylint: disable=broad-exception-caught
        logger.warning(
            "Could not enqueue demo scenario",
            extra={"scenario": scenario_id, "run_id": run_id},
        )
        return False
    return True


def _mint(kind: str, fields: dict[str, Any]) -> dict[str, Any]:
    """Mint the envelope kwargs; the worker refuses jobs without one (ADR-018)."""
    settings = get_settings()
    return sign_job(
        kind,
        fields,
        secret=settings.job_signing_secret.get_secret_value(),
        ttl_seconds=settings.job_signature_ttl_seconds,
    )


async def close_arq_pool() -> None:
    """Release the ARQ connection pool (gateway shutdown)."""
    global _pool
    pool, _pool = _pool, None
    if pool is not None:
        await pool.aclose()
