import time

import redis.asyncio as aioredis
from arq import create_pool
from arq.connections import RedisSettings
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.models.models import SyncState
from app.schemas.sync import (
    RateLimitStatus,
    SyncSource,
    SyncStateItem,
    SyncStatusResponse,
    SyncTriggerResponse,
)
from app.services.ingestor import NVD_RATE_LIMIT_KEY

router = APIRouter(prefix="/api/sync", tags=["sync"])

_SOURCE_JOB_MAP: dict[str, str] = {
    "nvd": "job_sync_nvd",
    "mitre": "job_sync_mitre",
    "exploitdb": "job_sync_exploitdb",
    "seed": "job_seed_demo",
}


@router.post("/{source}", response_model=SyncTriggerResponse)
async def trigger_sync(source: SyncSource) -> SyncTriggerResponse:
    job_name = _SOURCE_JOB_MAP.get(source)
    if not job_name:
        raise HTTPException(status_code=400, detail=f"Unsupported sync source: {source}")

    pool = await create_pool(RedisSettings.from_dsn(settings.REDIS_URL))
    try:
        job = await pool.enqueue_job(job_name)
    finally:
        await pool.close()

    if job is None:
        raise HTTPException(status_code=500, detail="Failed to enqueue sync job")

    return SyncTriggerResponse(job_id=job.job_id, source=source, status="queued")


@router.get("/status", response_model=SyncStatusResponse)
async def get_sync_status(db: AsyncSession = Depends(get_db)) -> SyncStatusResponse:
    result = await db.execute(select(SyncState).order_by(SyncState.source))
    rows = result.scalars().all()

    window_seconds = settings.NVD_RATE_WINDOW_SECONDS
    limit = settings.nvd_rate_limit
    used = 0

    redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        now_ms = int(time.time() * 1000)
        window_ms = window_seconds * 1000
        await redis_client.zremrangebyscore(
            NVD_RATE_LIMIT_KEY, "-inf", now_ms - window_ms
        )
        used = int(await redis_client.zcard(NVD_RATE_LIMIT_KEY))
    finally:
        await redis_client.aclose()

    return SyncStatusResponse(
        sources=[SyncStateItem.model_validate(row) for row in rows],
        rate_limit=RateLimitStatus(
            used=used,
            limit=limit,
            window_seconds=window_seconds,
        ),
    )
