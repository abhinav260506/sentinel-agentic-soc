from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, Request, status, Query
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.incident import (
    IncidentCreate,
    IncidentUpdate,
    IncidentRead,
    IncidentStatusUpdate,
    IncidentVerdictUpdate,
    AnalystNoteCreate,
    IncidentGraph,
)
from app.schemas.incident_qa import IncidentQAQuery, IncidentQAResponse
from app.schemas.alert import AlertRead
from app.services.incident_service import incident_service
from app.api.deps import require_roles, get_client_ip
from app.core.security import RoleEnum
from app.models.user import User

router = APIRouter(prefix="/incidents", tags=["Incident Management"])


@router.get("/", response_model=List[IncidentRead])
def list_incidents(
    status: Optional[str] = Query(None, description="Filter by status: OPEN, INVESTIGATING, CONTAINED, RESOLVED, CLOSED, FALSE_POSITIVE"),
    severity: Optional[str] = Query(None, description="Filter by severity: LOW, MEDIUM, HIGH, CRITICAL"),
    priority: Optional[str] = Query(None, description="Filter by priority: P1, P2, P3, P4"),
    user: Optional[str] = Query(None, description="Filter by affected user"),
    host: Optional[str] = Query(None, description="Filter by affected host"),
    assigned_to_id: Optional[int] = Query(None, description="Filter by assigned analyst ID"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[IncidentRead]:
    """List correlated security incidents with multi-dimensional filtering."""
    return incident_service.list_incidents(
        db,
        status=status,
        severity=severity,
        priority=priority,
        user=user,
        host=host,
        assigned_to_id=assigned_to_id,
        skip=skip,
        limit=limit,
    )


@router.post("/", response_model=IncidentRead, status_code=status.HTTP_201_CREATED)
def create_incident(
    request: Request,
    incident_in: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> IncidentRead:
    """Create a new correlated security incident manually."""
    client_ip = get_client_ip(request)
    return incident_service.create_incident(
        db,
        incident_in=incident_in,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.post("/correlate", response_model=List[IncidentRead])
def trigger_correlation(
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER])
    ),
) -> List[IncidentRead]:
    """
    Trigger the deterministic correlation engine to cluster active alerts into unified incidents.
    100% deterministic graph clustering with Zero-LLM dependency.
    """
    client_ip = get_client_ip(request)
    return incident_service.correlate_alerts(
        db,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.get("/{incident_id}", response_model=IncidentRead)
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> IncidentRead:
    """Retrieve complete incident dossier with timeline, blast radius, indicators, and MITRE mapping."""
    return incident_service.get_incident(db, identifier=incident_id)


@router.patch("/{incident_id}", response_model=IncidentRead)
def update_incident(
    request: Request,
    incident_id: str,
    incident_in: IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> IncidentRead:
    """Update incident attributes, risk scores, or assigned analyst."""
    client_ip = get_client_ip(request)
    return incident_service.update_incident(
        db,
        identifier=incident_id,
        incident_in=incident_in,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.patch("/{incident_id}/status", response_model=IncidentRead)
def update_incident_status(
    request: Request,
    incident_id: str,
    status_update: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> IncidentRead:
    """Transition incident lifecycle status with audit logging."""
    client_ip = get_client_ip(request)
    return incident_service.update_status(
        db,
        identifier=incident_id,
        new_status=status_update.status.value,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.patch("/{incident_id}/verdict", response_model=IncidentRead)
def update_incident_verdict(
    request: Request,
    incident_id: str,
    verdict_update: IncidentVerdictUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> IncidentRead:
    """Set analyst verdict (TRUE_POSITIVE, BENIGN_POSITIVE, FALSE_POSITIVE, UNDECIDED) with notes."""
    client_ip = get_client_ip(request)
    return incident_service.update_verdict(
        db,
        identifier=incident_id,
        verdict=verdict_update.verdict.value,
        notes=verdict_update.notes,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.post("/{incident_id}/notes", response_model=IncidentRead)
def add_analyst_note(
    request: Request,
    incident_id: str,
    note_in: AnalystNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> IncidentRead:
    """Append a human analyst note to the incident dossier."""
    client_ip = get_client_ip(request)
    return incident_service.add_analyst_note(
        db,
        identifier=incident_id,
        text=note_in.text,
        author_username=current_user.username,
        actor_id=current_user.id,
        client_ip=client_ip,
    )


@router.get("/{incident_id}/timeline")
def get_incident_timeline(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[Dict[str, Any]]:
    """Retrieve chronologically ordered attack timeline for this incident."""
    return incident_service.get_timeline(db, identifier=incident_id)


@router.get("/{incident_id}/graph", response_model=IncidentGraph)
def get_incident_graph(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> Dict[str, Any]:
    """Retrieve entity & attack graph (Nodes & Edges) for this incident."""
    return incident_service.get_graph(db, identifier=incident_id)


@router.get("/{incident_id}/alerts", response_model=List[AlertRead])
def get_incident_alerts(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[AlertRead]:
    """Retrieve all correlated security alerts linked to this incident."""
    return incident_service.get_related_alerts(db, identifier=incident_id)


@router.get("/{incident_id}/entities")
def get_incident_entities(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> Dict[str, Any]:
    """Retrieve affected entities summary (users, hosts, IPs, indicators, techniques)."""
    return incident_service.get_related_entities(db, identifier=incident_id)


@router.post("/{incident_id}/qa", response_model=IncidentQAResponse)
def ask_incident_question(
    incident_id: str,
    query: IncidentQAQuery,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER, RoleEnum.AUDITOR])
    ),
) -> IncidentQAResponse:
    """
    Ask a grounded investigation question regarding this incident.
    Returns strictly verified answers with real database evidence citations.
    """
    from app.services.incident_qa_service import incident_qa_service
    return incident_qa_service.answer_question(db, incident_id=incident_id, query=query)

