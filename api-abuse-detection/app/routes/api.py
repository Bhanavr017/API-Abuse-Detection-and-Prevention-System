from fastapi import APIRouter, Header, HTTPException, Request, Depends
from sqlalchemy import select
from app.models.database import AsyncSessionLocal, APIKey

router = APIRouter()

async def verify_api_key(x_api_key: str = Header(...)):
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(APIKey).where(APIKey.key == x_api_key))
        key = result.scalar_one_or_none()
        if not key or not key.is_active:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return key

@router.get("/data")
async def get_data(
    request: Request,
    api_key=Depends(verify_api_key)
):
    """Protected endpoint — requires valid X-API-Key header"""
    return {
        "message": "Access granted",
        "owner": api_key.owner,
        "data": [1, 2, 3, 4, 5]
    }

@router.post("/submit")
async def submit_data(
    payload: dict,
    request: Request,
    api_key=Depends(verify_api_key)
):
    return {
        "owner": api_key.owner,
        "received": payload,
        "status": "processed"
    }
