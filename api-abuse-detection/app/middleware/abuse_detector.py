import time, json
from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from app.middleware.rate_limiter import RateLimiter
from app.config import settings

SUSPICIOUS_PATTERNS = [
    "../", "..\\", "<script", "union select", "drop table",
    "/etc/passwd", "cmd=", "exec(", "eval(", "%00",
    "..%2f", "..%5c", "%2e%2e", "select%20", "union%20"
]

# These paths are NEVER blocked — admin always has access
WHITELIST_PATHS = [
    "/admin/",
    "/health",
    "/docs",
    "/openapi.json"
]

class AbuseDetectionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start = time.time()
        client_ip = request.client.host
        api_key   = request.headers.get("X-API-Key", "anonymous")
        identifier = api_key if api_key != "anonymous" else client_ip

        # Skip ALL checks for whitelisted paths (admin, health, docs)
        path = request.url.path
        for wp in WHITELIST_PATHS:
            if path.startswith(wp):
                response = await call_next(request)
                duration = round(time.time() - start, 4)
                redis = getattr(request.app.state, "redis", None)
                if redis:
                    log = {"ip": client_ip, "key": api_key, "path": path,
                           "method": request.method, "status": str(response.status_code),
                           "ms": str(duration), "flagged": "False", "reason": ""}
                    await redis.xadd("req:logs", log, maxlen=5000)
                return response

        redis = getattr(request.app.state, "redis", None)
        if not redis:
            return await call_next(request)

        # 1. Check if blocked
        if await redis.get(f"blocked:{identifier}"):
            await redis.xadd(
                "req:logs",
                {
                    "ip": client_ip,
                    "key": api_key,
                    "path": request.url.path,
                    "method": request.method,
                    "status": "429",
                    "ms": "0",
                    "flagged": "True",
                    "reason": "abuse detected"
                }
            )
            return JSONResponse({"error": "blocked", "reason": "abuse detected"},
                                status_code=429)

        # 2. Rate limit check
        limiter = RateLimiter(redis)
        allowed, info = await limiter.is_allowed(identifier)
        if not allowed:
            await self._record_violation(redis, identifier, info["reason"])

            await redis.xadd(
                "req:logs",
                {
                    "ip": client_ip,
                    "key": api_key,
                    "path": request.url.path,
                    "method": request.method,
                    "status": "429",
                    "ms": "0",
                    "flagged": "True",
                    "reason": info["reason"]
                }
            )

            return JSONResponse(
                {"error": "rate_limit_exceeded", "detail": info},
                status_code=429
            )

        # 3. Inspect full raw URL
        full_url = str(request.url).lower()
        flag, reason = self._inspect_url(full_url)

        response = await call_next(request)
        duration = round(time.time() - start, 4)

        # 4. Log to Redis stream
        log = {"ip": client_ip, "key": api_key, "path": path,
               "method": request.method, "status": str(response.status_code),
               "ms": str(duration), "flagged": str(flag), "reason": reason or ""}
        await redis.xadd("req:logs", log, maxlen=5000)

        if flag:
            await self._record_violation(redis, identifier, reason)
            print(f"🚨 FLAGGED: {full_url} — reason: {reason}")

        return response

    def _inspect_url(self, full_url: str):
        for pattern in SUSPICIOUS_PATTERNS:
            if pattern in full_url:
                return True, f"suspicious_pattern:{pattern}"
        return False, None

    async def _record_violation(self, redis, identifier: str, reason: str):
        key = f"violations:{identifier}"
        count = await redis.incr(key)
        await redis.expire(key, 3600)
        if count >= settings.block_threshold:
            await redis.setex(f"blocked:{identifier}", 3600,
                              json.dumps({"reason": reason, "count": count}))
            await redis.xadd("abuse:events",
                {"identifier": identifier, "reason": reason, "count": str(count)})
            print(f"🔴 BLOCKED: {identifier} — reason: {reason}")
