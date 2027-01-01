import uuid

import pytest
import pytest_asyncio
import redis.asyncio as aioredis

from app.core.config import settings
from app.core.rate_limiter import SlidingWindowRateLimiter


@pytest_asyncio.fixture
async def redis_client():
    client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    try:
        await client.ping()
    except Exception as exc:
        await client.aclose()
        pytest.skip(f"Redis is not reachable at {settings.REDIS_URL}: {exc}")
    yield client
    await client.aclose()


@pytest.mark.asyncio
async def test_sliding_window_allows_5_and_rejects_6_and_7(redis_client):
    key = f"test:ratelimit:{uuid.uuid4().hex}"
    limiter = SlidingWindowRateLimiter(
        redis_client=redis_client,
        max_requests=5,
        window_seconds=5,
    )

    try:
        results = [await limiter.acquire(key) for _ in range(7)]

        # First 5 requests must be allowed immediately
        for idx in range(5):
            allowed, retry_after = results[idx]
            assert allowed is True, f"Request {idx + 1} should be allowed"
            assert retry_after == 0.0

        # Requests 6 and 7 must be rejected with a positive retry_after_seconds
        for idx in (5, 6):
            allowed, retry_after = results[idx]
            assert allowed is False, f"Request {idx + 1} should be rejected"
            assert retry_after > 0.0, f"Request {idx + 1} retry_after should be > 0"
    finally:
        await redis_client.delete(key)
