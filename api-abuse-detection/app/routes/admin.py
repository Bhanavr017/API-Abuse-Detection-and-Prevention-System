import json
from fastapi import APIRouter, Request
from app.middleware.rate_limiter import RateLimiter

router = APIRouter()

@router.get("/stats/{identifier}")
async def get_stats(identifier: str, request: Request):
    redis = request.app.state.redis
    limiter = RateLimiter(redis)
    stats = await limiter.get_stats(identifier)
    blocked = await redis.get(f"blocked:{identifier}")
    violations = await redis.get(f"violations:{identifier}")
    return {
        "identifier": identifier,
        "rate_limit_stats": stats,
        "is_blocked": blocked is not None,
        "block_info": json.loads(blocked) if blocked else None,
        "violation_count": int(violations) if violations else 0,
    }

@router.get("/logs")
async def get_logs(request: Request, count: int = 50):
    redis = request.app.state.redis
    entries = await redis.xrevrange("req:logs", count=count)
    logs = [{k.decode(): v.decode() for k, v in e[1].items()} for e in entries]
    return {"logs": logs, "count": len(logs)}

@router.get("/abuse-events")
async def get_abuse_events(request: Request, count: int = 20):
    redis = request.app.state.redis
    entries = await redis.xrevrange("abuse:events", count=count)
    events = [{k.decode(): v.decode() for k, v in e[1].items()} for e in entries]
    return {"events": events}

@router.delete("/unblock/{identifier}")
async def unblock(identifier: str, request: Request):
    redis = request.app.state.redis
    await redis.delete(f"blocked:{identifier}")
    await redis.delete(f"violations:{identifier}")
    return {"message": f"{identifier} unblocked"}

@router.post("/train-model")
async def train_model(request: Request):
    from app.ml.anomaly_detector import train_from_redis
    redis = request.app.state.redis
    success = await train_from_redis(redis)
    return {"trained": success, "message": "Model updated" if success else "Need more data (min 20 logs)"}

@router.post("/analyze/{identifier}")
async def analyze_identifier(identifier: str, request: Request):
    from app.ml.anomaly_detector import detector
    redis = request.app.state.redis
    entries = await redis.xrange("req:logs", count=100)
    logs = [{k.decode(): v.decode() for k, v in e[1].items()}
            for e in entries if e[1].get(b"key", b"").decode() == identifier]
    if not logs:
        return {"error": "No logs found for this identifier"}
    results = [{"log": l, "anomaly": detector.predict(l)} for l in logs[-10:]]
    anomalies = sum(1 for r in results if r["anomaly"][0])
    return {"identifier": identifier, "analyzed": len(results),
            "anomalies_detected": anomalies, "details": results}
