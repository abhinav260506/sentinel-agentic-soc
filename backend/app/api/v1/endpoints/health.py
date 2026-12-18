from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import text
from datetime import datetime, timezone
from app.db.session import get_db
from app.schemas.health import HealthResponse, ReadinessResponse

router = APIRouter()


@router.get("/health", response_model=HealthResponse, tags=["System Health"])
def get_health() -> HealthResponse:
    """Detailed health check endpoint reporting service status and version."""
    return HealthResponse(
        status="ok",
        version="1.0.0",
        timestamp=datetime.now(timezone.utc),
        service="Agentic Threat Detection Platform",
    )


@router.get("/healthz", tags=["System Health"])
def liveness_probe():
    """Kubernetes / Container liveness probe."""
    return {"status": "alive"}


@router.get("/readyz", response_model=ReadinessResponse, tags=["System Health"])
def readiness_probe(db: Session = Depends(get_db)):
    """Kubernetes / Container readiness probe verifying database connectivity."""
    db_status = "healthy"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        db_status = f"unhealthy: {str(e)}"

    return ReadinessResponse(
        status="ready" if db_status == "healthy" else "degraded",
        database=db_status,
        components={
            "database": db_status,
            "rule_engine": "ready",
            "correlation_engine": "ready",
            "agent_swarm": "standby",
        },
    )
