import secrets
from fastapi import APIRouter, HTTPException
from sqlalchemy import select
from app.models.database import AsyncSessionLocal, APIKey

router = APIRouter()

@router.post("/generate-key")
async def generate_api_key(owner: str):
    """Generate a new API key for a user/service"""
    key = "ak_" + secrets.token_hex(24)
    async with AsyncSessionLocal() as db:
        db.add(APIKey(key=key, owner=owner))
        await db.commit()
    return {"api_key": key, "owner": owner, "note": "Store this key safely!"}

@router.get("/validate-key/{key}")
async def validate_key(key: str):
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(APIKey).where(APIKey.key == key))
        api_key = result.scalar_one_or_none()
        if not api_key or not api_key.is_active:
            raise HTTPException(status_code=401, detail="Invalid or inactive key")
        return {"valid": True, "owner": api_key.owner}
