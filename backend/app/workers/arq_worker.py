import logging
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

import redis.asyncio as aioredis
from arq.connections import RedisSettings
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.core.config import settings
from app.core.database import AsyncSessionLocal, init_db
from app.models.models import SyncState
from app.services.ingestor import (
    seed_realistic_dataset,
    sync_exploitdb,
    sync_mitre,
    sync_nvd,
)

logger = logging.getLogger(__name__)


async def _set_sync_state(
    source: str,
    status: str,
    records_processed: int | None = None,
    last_cursor: str | None = None,
    error_message: str | None = None,
) -> None:
    now_utc = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as session:
        values: dict[str, Any] = {
            "source": source,
            "status": status,
            "error_message": error_message,
        }
        update_set: dict[str, Any] = {
            "status": status,
            "error_message": error_message,
        }
        if records_processed is not None:
            values["records_processed"] = records_processed
            update_set["records_processed"] = records_processed
        if last_cursor is not None:
            values["last_cursor"] = last_cursor
            update_set["last_cursor"] = last_cursor
        if status == "idle":
            values["last_synced_at"] = now_utc
            update_set["last_synced_at"] = now_utc

        stmt = pg_insert(SyncState).values(**values).on_conflict_do_update(
            index_elements=[SyncState.source],
            set_=update_set,
        )
        await session.execute(stmt)
        await session.commit()


async def _run_source_job(
    source: str,
    fn: Callable[[], Awaitable[tuple[int, str]]],
) -> dict[str, Any]:
    await _set_sync_state(source=source, status="running", error_message=None)
    try:
        processed, cursor = await fn()
        await _set_sync_state(
            source=source,
            status="idle",
            records_processed=processed,
            last_cursor=cursor,
            error_message=None,
        )
        return {"source": source, "status": "idle", "records_processed": processed}
    except Exception as exc:
        logger.exception("Sync job failed for source=%s", source)
        await _set_sync_state(
            source=source,
            status="failed",
            error_message=str(exc),
        )
        raise


async def job_sync_nvd(ctx: dict[str, Any]) -> dict[str, Any]:
    async def _task() -> tuple[int, str]:
        redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            async with AsyncSessionLocal() as session:
                return await sync_nvd(session, redis_client)
        finally:
            await redis_client.aclose()

    return await _run_source_job("nvd", _task)


async def job_sync_mitre(ctx: dict[str, Any]) -> dict[str, Any]:
    async def _task() -> tuple[int, str]:
        async with AsyncSessionLocal() as session:
            return await sync_mitre(session)

    return await _run_source_job("mitre", _task)


async def job_sync_exploitdb(ctx: dict[str, Any]) -> dict[str, Any]:
    async def _task() -> tuple[int, str]:
        async with AsyncSessionLocal() as session:
            return await sync_exploitdb(session)

    return await _run_source_job("exploitdb", _task)


async def job_seed_demo(ctx: dict[str, Any]) -> dict[str, Any]:
    await _set_sync_state(source="nvd", status="running", error_message=None)
    try:
        async with AsyncSessionLocal() as session:
            result = await seed_realistic_dataset(session)
        return {"source": "seed", "status": "idle", **result}
    except Exception as exc:
        logger.exception("Seed job failed")
        await _set_sync_state(source="nvd", status="failed", error_message=str(exc))
        raise


async def startup(ctx: dict[str, Any]) -> None:
    await init_db()


class WorkerSettings:
    functions = [job_sync_nvd, job_sync_mitre, job_sync_exploitdb, job_seed_demo]
    on_startup = startup
    redis_settings = RedisSettings.from_dsn(settings.REDIS_URL)
    max_jobs = 4
    job_timeout = 600
