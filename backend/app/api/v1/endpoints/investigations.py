from typing import List, Dict, Any
from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.investigation import InvestigationRead, InvestigationTraceItem
from app.services.investigation_service import investigation_service
from app.api.deps import require_roles, get_client_ip
from app.core.security import RoleEnum
from app.models.user import User

router = APIRouter(prefix="/investigations", tags=["Autonomous Multi-Agent Investigation"])


@router.post("/{incident_id}/start", response_model=InvestigationRead, status_code=status.HTTP_201_CREATED)
def start_investigation(
    request: Request,
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER])
    ),
) -> InvestigationRead:
    """
    Launch an autonomous multi-agent investigation for an incident.
    Executes LangGraph state machine across Supervisor, Investigation, Correlation,
    Threat Intel, MITRE, Evidence Validation, Risk, and Reporting agents.
    """
    client_ip = get_client_ip(request)
    return investigation_service.start_investigation(
        db,
        incident_identifier=incident_id,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.get("/{investigation_id}", response_model=InvestigationRead)
def get_investigation(
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> InvestigationRead:
    """Retrieve complete autonomous investigation dossier, hypotheses, findings, and final report."""
    return investigation_service.get_investigation(db, identifier=investigation_id)


@router.get("/incident/{incident_id}/latest", response_model=InvestigationRead)
def get_latest_investigation_for_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> InvestigationRead:
    """Retrieve the most recent autonomous multi-agent investigation executed for an incident."""
    return investigation_service.get_latest_for_incident(db, incident_identifier=incident_id)


@router.get("/{investigation_id}/trace", response_model=List[Dict[str, Any]])
def get_investigation_trace(
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[Dict[str, Any]]:
    """Retrieve step-by-step audit trace of all agent actions, tool calls, model versions, and latencies."""
    return investigation_service.get_trace(db, identifier=investigation_id)


@router.post("/{investigation_id}/approve", response_model=InvestigationRead)
def approve_investigation(
    request: Request,
    investigation_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> InvestigationRead:
    """Human analyst signs off / approves recommended containment and eradication actions."""
    client_ip = get_client_ip(request)
    return investigation_service.approve_recommendations(
        db,
        identifier=investigation_id,
        actor_id=current_user.id,
        client_ip=client_ip,
    )
