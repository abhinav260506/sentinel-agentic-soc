from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from typing import Generator
from app.core.config import settings
from app.core.logging import get_logger

logger = get_logger(__name__)

db_url = settings.DATABASE_URL

import json

connect_args = {}
if db_url.startswith("sqlite"):
    connect_args["check_same_thread"] = False


def default_json_serializer(obj):
    return json.dumps(obj, default=str)


try:
    engine = create_engine(
        db_url,
        connect_args=connect_args,
        pool_pre_ping=True,
        json_serializer=default_json_serializer,
    )
    # Test connection
    with engine.connect() as conn:
        logger.info(f"Database connected successfully via {db_url.split('@')[-1] if '@' in db_url else 'SQLite'}")
except Exception as e:
    logger.warning(f"Could not connect to configured DATABASE_URL ({e}). Falling back to local SQLite.")
    db_url = "sqlite:///./threat_detect.db"
    engine = create_engine(
        db_url,
        connect_args={"check_same_thread": False},
        json_serializer=default_json_serializer,
    )

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db() -> Generator:
    """Dependency for acquiring a transactional database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
