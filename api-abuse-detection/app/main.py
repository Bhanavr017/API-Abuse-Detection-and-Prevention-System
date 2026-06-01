from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.models.database import init_db
from app.routes import auth, api, admin
from app.middleware.abuse_detector import AbuseDetectionMiddleware
import redis.asyncio as aioredis
from app.config import settings

app = FastAPI(title="API Abuse Detection System", version="1.0.0")

app.add_middleware(CORSMiddleware, allow_origins=["*"],
    allow_methods=["*"], allow_headers=["*"])
app.add_middleware(AbuseDetectionMiddleware)

app.include_router(auth.router, prefix="/auth", tags=["auth"])
app.include_router(api.router, prefix="/api", tags=["api"])
app.include_router(admin.router, prefix="/admin", tags=["admin"])

@app.on_event("startup")
async def startup():
    await init_db()
    app.state.redis = await aioredis.from_url(settings.redis_url)
    print("✅ Database and Redis initialized")

@app.get("/health")
async def health():
    return {"status": "ok", "message": "API Abuse Detection System is running"}
