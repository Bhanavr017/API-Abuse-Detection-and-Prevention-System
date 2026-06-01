import time
import redis.asyncio as aioredis
from app.config import settings

class RateLimiter:
    def __init__(self, redis_client):
        self.redis = redis_client

    async def is_allowed(self, identifier: str) -> tuple[bool, dict]:
        """Sliding window rate limiter — returns (allowed, info)"""
        now = time.time()
        minute_key = f"rl:min:{identifier}"
        hour_key   = f"rl:hr:{identifier}"

        # Remove old entries (sliding window)
        await self.redis.zremrangebyscore(minute_key, 0, now - 60)
        await self.redis.zremrangebyscore(hour_key,   0, now - 3600)

        min_count  = await self.redis.zcard(minute_key)
        hour_count = await self.redis.zcard(hour_key)

        if min_count >= settings.rate_limit_per_minute:
            return False, {"reason": "minute_limit", "count": min_count,
                           "limit": settings.rate_limit_per_minute}
        if hour_count >= settings.rate_limit_per_hour:
            return False, {"reason": "hour_limit", "count": hour_count,
                           "limit": settings.rate_limit_per_hour}

        # Record this request
        await self.redis.zadd(minute_key, {str(now): now})
        await self.redis.zadd(hour_key,   {str(now): now})
        await self.redis.expire(minute_key, 120)
        await self.redis.expire(hour_key,   7200)

        return True, {"min_count": min_count + 1, "hour_count": hour_count + 1}

    async def get_stats(self, identifier: str) -> dict:
        now = time.time()
        min_key  = f"rl:min:{identifier}"
        hour_key = f"rl:hr:{identifier}"
        await self.redis.zremrangebyscore(min_key,  0, now - 60)
        await self.redis.zremrangebyscore(hour_key, 0, now - 3600)
        return {
            "requests_last_minute": await self.redis.zcard(min_key),
            "requests_last_hour":   await self.redis.zcard(hour_key),
        }
