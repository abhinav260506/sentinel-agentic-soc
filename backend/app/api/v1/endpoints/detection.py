from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.api.deps import require_roles, get_client_ip
from app.core.security import RoleEnum
from app.models.user import User
from app.models.event import SecurityEvent
from app.schemas.alert import AlertRead
from app.detection.coordinator import detection_coordinator
from app.detection.evaluation.evaluator import detection_evaluator
from app.services.audit_service import audit_service

router = APIRouter(prefix="/detection", tags=["Detection Engine"])


@router.get("/metadata")
def get_detection_metadata(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> Dict[str, Any]:
    """Retrieve metadata for all 4 detection layers, active rules, IOC indicator metrics, and ML specifications."""
    return detection_coordinator.get_metadata()


@router.post("/evaluate", response_model=List[AlertRead])
def evaluate_recent_telemetry(
    minutes_lookback: int = Query(30, ge=1, le=1440, description="Minutes of telemetry to evaluate"),
    db: Session = Depends(get_db),
    client_ip: str = Depends(get_client_ip),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN])
    ),
) -> List[AlertRead]:
    """
    Trigger detection engine evaluation across recent ingested telemetry.
    Runs Layer 1 (Rules), Layer 2 (IOCs), Layer 3 (Behavioral), and Layer 4 (ML Anomaly).
    """
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes_lookback)
    recent_events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.timestamp >= cutoff)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )

    created_alerts = detection_coordinator.evaluate_batch(db, recent_events)

    audit_service.log_action(
        db=db,
        action="DETECTION_EVALUATION_RUN",
        resource_type="detection_engine",
        resource_id=f"lookback:{minutes_lookback}m",
        user_id=current_user.id,
        ip_address=client_ip,
        details={
            "events_evaluated": len(recent_events),
            "alerts_generated": len(created_alerts),
        },
    )

    return created_alerts


@router.post("/evaluate-scenarios")
def evaluate_scenarios_benchmark(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.SECURITY_ENGINEER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> Dict[str, Any]:
    """
    Execute benchmark evaluation across all 10 synthetic attack scenarios and benign enterprise baseline.
    Returns mathematical Precision, Recall, F1, FPR, FNR, and PR-AUC.
    Zero fabricated metrics.
    """
    return detection_evaluator.evaluate_benchmark()
