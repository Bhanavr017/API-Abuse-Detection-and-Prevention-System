from sqlalchemy import Column, String, Integer, DateTime, Boolean, Float
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
from app.config import settings

engine = create_async_engine(settings.database_url)
AsyncSessionLocal = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
Base = declarative_base()

class APIKey(Base):
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True)
    key = Column(String, unique=True, index=True)
    owner = Column(String)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class RequestLog(Base):
    __tablename__ = "request_logs"
    id = Column(Integer, primary_key=True)
    api_key = Column(String, index=True)
    ip_address = Column(String)
    endpoint = Column(String)
    method = Column(String)
    status_code = Column(Integer)
    response_time = Column(Float)
    timestamp = Column(DateTime, default=datetime.utcnow)
    flagged = Column(Boolean, default=False)
    flag_reason = Column(String, nullable=True)

class BlockedEntity(Base):
    __tablename__ = "blocked_entities"
    id = Column(Integer, primary_key=True)
    identifier = Column(String, index=True)
    reason = Column(String)
    blocked_at = Column(DateTime, default=datetime.utcnow)
    unblock_at = Column(DateTime, nullable=True)

async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
