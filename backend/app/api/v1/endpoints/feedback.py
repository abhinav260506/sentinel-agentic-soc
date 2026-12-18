from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.user import User
from app.models.feedback import AnalystFeedback
from app.models.incident import Incident
from app.api.deps import require_roles
from app.core.security import RoleEnum
from app.services.feedback_service import feedback_service
from app.rag.episodic_memory import episodic_memory
from app.schemas.feedback import (
    AnalystFeedbackCreate,
    AnalystFeedbackRead,
    InstitutionalMemoryQueryResponse,
    SimilarIncidentMatch,
)

router = APIRouter()


@router.post(
    "/",
    response_model=AnalystFeedbackRead,
    status_code=status.HTTP_201_CREATED,
    summary="Record Analyst Feedback & Trigger Dynamic Tuning",
)
def record_analyst_feedback(
    payload: AnalystFeedbackCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> AnalystFeedbackRead:
    """
    Record an analyst feedback event (e.g. False Positive, True Positive, Risk Score Override).
    Dynamically tunes detection rule confidence and agent reasoning weights.
    """
    feedback = feedback_service.record_feedback(
        db=db,
        target_type=payload.target_type,
        target_id=payload.target_id,
        feedback_type=payload.feedback_type,
        original_value=payload.original_value,
        adjusted_value=payload.adjusted_value,
        rule_id=payload.rule_id,
        notes=payload.notes,
        analyst_username=current_user.username,
        analyst_id=current_user.id,
        metadata=payload.metadata,
    )
    return feedback


@router.get(
    "/",
    response_model=List[AnalystFeedbackRead],
    summary="List Recorded Analyst Feedback History",
)
def list_feedback_history(
    limit: int = Query(50, ge=1, le=200),
    target_type: Optional[str] = Query(None),
    rule_id: Optional[str] = Query(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[AnalystFeedbackRead]:
    """
    Retrieve historical analyst feedback audit records.
    """
    query = db.query(AnalystFeedback)
    if target_type:
        query = query.filter(AnalystFeedback.target_type == target_type.upper())
    if rule_id:
        query = query.filter(AnalystFeedback.rule_id == rule_id)

    return query.order_by(AnalystFeedback.created_at.desc()).limit(limit).all()


@router.get(
    "/tuning-stats",
    response_model=Dict[str, Any],
    summary="Get Rule Confidence Tuning Statistics",
)
def get_tuning_statistics(
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER])
    ),
) -> Dict[str, Any]:
    """
    Returns aggregated metrics on false positive rates and dynamically tuned rule confidence multipliers.
    """
    return feedback_service.get_tuning_statistics(db)


@router.get(
    "/similar-incidents",
    response_model=InstitutionalMemoryQueryResponse,
    summary="Query Episodic Memory for Case Precedents",
)
def search_similar_incidents(
    q: str = Query(..., description="Intrusion query keywords, TTPs, or summary"),
    top_k: int = Query(3, ge=1, le=10),
    min_similarity: float = Query(0.50, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> InstitutionalMemoryQueryResponse:
    """
    Search institutional SOC memory using dense semantic vectors + technique overlap.
    """
    matches = episodic_memory.query_similar_incidents(
        db=db,
        query=q,
        top_k=top_k,
        min_similarity=min_similarity,
    )
    briefing = episodic_memory.format_precedent_briefing(matches)

    return InstitutionalMemoryQueryResponse(
        query_title=q,
        precedent_briefing=briefing,
        total_matches=len(matches),
        matches=[SimilarIncidentMatch(**m) for m in matches],
    )


@router.get(
    "/incidents/{incident_id}/similar",
    response_model=InstitutionalMemoryQueryResponse,
    summary="Get Historical Precedents for Existing Incident",
)
def get_incident_precedents(
    incident_id: str,
    top_k: int = Query(3, ge=1, le=10),
    min_similarity: float = Query(0.50, ge=0.0, le=1.0),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> InstitutionalMemoryQueryResponse:
    """
    Query episodic memory for historical precedents matching an active incident.
    """
    if incident_id.isdigit():
        incident = db.query(Incident).filter(Incident.id == int(incident_id)).first()
    else:
        incident = db.query(Incident).filter(Incident.incident_id == incident_id).first()

    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    incident_dict = {
        "title": incident.title,
        "summary": incident.summary or incident.investigation_summary or "",
        "techniques": incident.techniques or [],
        "affected_assets": incident.affected_assets or [],
    }

    matches = episodic_memory.query_similar_incidents(
        db=db,
        query=incident_dict,
        top_k=top_k,
        min_similarity=min_similarity,
    )
    briefing = episodic_memory.format_precedent_briefing(matches)

    return InstitutionalMemoryQueryResponse(
        query_title=incident.title,
        precedent_briefing=briefing,
        total_matches=len(matches),
        matches=[SimilarIncidentMatch(**m) for m in matches],
    )
