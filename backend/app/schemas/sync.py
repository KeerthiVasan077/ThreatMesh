from datetime import datetime
from typing import Literal

from pydantic import BaseModel

SyncSource = Literal["nvd", "mitre", "exploitdb", "seed"]


class SyncTriggerResponse(BaseModel):
    job_id: str
    source: SyncSource
    status: str = "queued"


class SyncStateItem(BaseModel):
    source: str
    last_cursor: str | None = None
    records_processed: int = 0
    status: str = "idle"
    error_message: str | None = None
    last_synced_at: datetime | None = None

    model_config = {"from_attributes": True}


class RateLimitStatus(BaseModel):
    used: int
    limit: int
    window_seconds: int


class SyncStatusResponse(BaseModel):
    sources: list[SyncStateItem]
    rate_limit: RateLimitStatus
