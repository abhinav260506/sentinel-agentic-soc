from fastapi import APIRouter
from app.api.v1.endpoints import (
    health,
    auth,
    users,
    events,
    alerts,
    incidents,
    audit,
    detection,
    investigations,
    knowledge,
    response,
    metrics,
    security_eval,
    feedback,
)

api_router = APIRouter()

api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(events.router)
api_router.include_router(alerts.router)
api_router.include_router(incidents.router)
api_router.include_router(audit.router)
api_router.include_router(detection.router)
api_router.include_router(investigations.router)
api_router.include_router(knowledge.router)
api_router.include_router(response.router)
api_router.include_router(metrics.router)
api_router.include_router(security_eval.router)
api_router.include_router(feedback.router, prefix="/feedback", tags=["Analyst Feedback & Institutional Memory"])

