import asyncio
import time
import uuid

import redis.asyncio as aioredis

from app.core.config import settings

# Atomic sliding-window rate limiter implemented over a Redis sorted set.
# KEYS[1]: rate-limit key
# ARGV[1]: current timestamp in milliseconds
# ARGV[2]: window duration in milliseconds
# ARGV[3]: maximum allowed requests inside the window
# ARGV[4]: unique member ID for this request
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local max_requests = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)

if count < max_requests then
    redis.call('ZADD', key, now_ms, member)
    redis.call('EXPIRE', key, math.ceil(window_ms / 1000) + 1)
    return {1, 0}
else
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after_ms = (tonumber(oldest[2]) + window_ms) - now_ms
    if retry_after_ms < 1 then
        retry_after_ms = 1
    end
    redis.call('EXPIRE', key, math.ceil(window_ms / 1000) + 1)
    return {0, retry_after_ms}
end
"""


class SlidingWindowRateLimiter:
    """Async Redis sliding-window rate limiter using atomic Lua + sorted sets."""

    def __init__(
        self,
        redis_client: aioredis.Redis,
        max_requests: int | None = None,
        window_seconds: int | None = None,
    ) -> None:
        self.redis = redis_client
        self.max_requests = (
            max_requests if max_requests is not None else settings.nvd_rate_limit
        )
        self.window_seconds = (
            window_seconds
            if window_seconds is not None
            else settings.NVD_RATE_WINDOW_SECONDS
        )
        self._script = self.redis.register_script(_SLIDING_WINDOW_LUA)

    async def acquire(self, key: str) -> tuple[bool, float]:
        """Attempt to consume one slot for `key`.

        Returns `(allowed, retry_after_seconds)`.
        """
        now_ms = int(time.time() * 1000)
        window_ms = int(self.window_seconds * 1000)
        member = f"{now_ms}:{uuid.uuid4().hex}"

        allowed, retry_after_ms = await self._script(
            keys=[key],
            args=[now_ms, window_ms, self.max_requests, member],
        )
        if int(allowed) == 1:
            return True, 0.0
        return False, max(float(retry_after_ms) / 1000.0, 0.001)

    async def wait_for_slot(self, key: str) -> None:
        """Sleep asynchronously until a rate-limit slot is granted for `key`."""
        while True:
            allowed, retry_after = await self.acquire(key)
            if allowed:
                return
            await asyncio.sleep(retry_after)
