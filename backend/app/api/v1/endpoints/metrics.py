from typing import Any
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.api.deps import require_roles
from app.core.security import RoleEnum
from app.models.user import User
from app.schemas.metrics import SOCMetricsResponse, EvaluationBenchmarkResponse
from app.services.metrics_service import metrics_service

router = APIRouter(prefix="/metrics", tags=["SOC Metrics & Evaluation"])


@router.get("/soc", response_model=SOCMetricsResponse)
def get_soc_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER, RoleEnum.AUDITOR])
    ),
) -> SOCMetricsResponse:
    """
    Retrieve real-time calculated enterprise SOC operational metrics:
    total alerts, new alerts, critical alerts, high alerts, open incidents,
    false-positive rate, detection rate, MTTD, MTTR, mean triage time,
    and AI-assisted triage percentage.
    """
    return metrics_service.get_soc_metrics(db)


@router.get("/evaluation", response_model=EvaluationBenchmarkResponse)
def get_evaluation_metrics(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER, RoleEnum.AUDITOR])
    ),
) -> EvaluationBenchmarkResponse:
    """
    Retrieve true mathematical detection engine evaluation metrics:
    True Positives, False Positives, Precision, Recall, F1-Score, FPR, PR-AUC.
    """
    return metrics_service.get_evaluation_metrics()
