"""
REST Endpoints for Risk Engine, Policy Engine, Human Approval, and Response Containment.
Phase 7 Zero-Trust Autonomous Threat Detection.
"""

from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, Request, status, Query, HTTPException
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.api.deps import require_roles, get_client_ip
from app.core.security import RoleEnum
from app.models.user import User
from app.schemas.response import (
    RiskEvaluationRequest,
    RiskEvaluationResponse,
    PolicyEvaluationRequest,
    PolicyEvaluationResponse,
    ResponseActionCreate,
    ResponseActionRead,
    ResponseApprovalRequest,
    AutonomyLevelUpdate,
)
from app.services.risk_engine import risk_engine
from app.services.policy_engine import policy_engine
from app.services.response_service import response_service
from app.repositories.response_repo import response_action_repo
from app.response.mock_adapters import mock_adapters

router = APIRouter(prefix="/response", tags=["Response, Risk & Human Oversight"])


@router.post("/risk/evaluate", response_model=RiskEvaluationResponse)
def evaluate_risk(
    req: RiskEvaluationRequest,
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER, RoleEnum.AUDITOR])
    ),
) -> RiskEvaluationResponse:
    """
    Deterministically computes quantitative risk score (0-100), severity, and business impact.
    Uses multi-factor mathematical weights without arbitrary LLM hallucinations.
    """
    return risk_engine.calculate_risk(req)


@router.post("/policy/evaluate", response_model=PolicyEvaluationResponse)
def evaluate_policy(
    req: PolicyEvaluationRequest,
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER, RoleEnum.AUDITOR])
    ),
) -> PolicyEvaluationResponse:
    """
    Validates proposed action against policy autonomy levels, safety barriers, and protected targets.
    """
    return policy_engine.evaluate_policy(req)


@router.get("/policy/autonomy", response_model=Dict[str, Any])
def get_autonomy_level(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> Dict[str, Any]:
    """Returns current active autonomy level and audit change history."""
    return {
        "current_autonomy_level": policy_engine.get_current_autonomy_level(),
        "supported_levels": [
            "LEVEL_0_OBSERVE",
            "LEVEL_1_RECOMMEND",
            "LEVEL_2_HUMAN_APPROVAL",
            "LEVEL_3_CONTROLLED_AUTONOMOUS",
        ],
        "history": policy_engine.get_autonomy_history(),
    }


@router.post("/policy/autonomy", response_model=Dict[str, Any])
def set_autonomy_level(
    req: AutonomyLevelUpdate,
    current_user: User = Depends(require_roles([RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])),
) -> Dict[str, Any]:
    """
    Modifies system autonomy level.
    Requires elevated privileges (SOC_MANAGER or ADMIN).
    """
    try:
        entry = policy_engine.set_autonomy_level(
            level=req.autonomy_level,
            reason=req.reason,
            operator=current_user.username,
        )
        return {"message": f"Autonomy level successfully updated to {req.autonomy_level}.", "details": entry}
    except ValueError as ve:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))


@router.post("/actions", response_model=ResponseActionRead, status_code=status.HTTP_201_CREATED)
def propose_action(
    req: ResponseActionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.SECURITY_ENGINEER])
    ),
) -> ResponseActionRead:
    """Propose a new response containment action subject to policy verification."""
    action = response_service.create_action(
        db=db,
        req=req,
        creator=f"USER:{current_user.username}",
        operator_id=current_user.id,
    )
    return action


@router.get("/actions", response_model=List[ResponseActionRead])
def list_actions(
    incident_id: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    action_type: Optional[str] = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> List[ResponseActionRead]:
    """Lists response containment actions with optional filtering."""
    if incident_id:
        return response_action_repo.get_by_incident_id(db, incident_id)
    return response_action_repo.list_actions(db, status=status_filter, action_type=action_type, skip=skip, limit=limit)


@router.get("/actions/pending", response_model=List[ResponseActionRead])
def list_pending_approval(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> List[ResponseActionRead]:
    """Retrieve queue of containment actions currently awaiting human analyst sign-off."""
    return response_action_repo.get_pending_approval(db, skip=skip, limit=limit)


@router.get("/actions/{action_id}", response_model=ResponseActionRead)
def get_action(
    action_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> ResponseActionRead:
    """Retrieve details, approval token, and execution receipt for a response action."""
    act = response_action_repo.get_by_action_id(db, action_id)
    if not act:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Action '{action_id}' not found.")
    return act


@router.post("/actions/{action_id}/decision", response_model=ResponseActionRead)
def approve_or_reject_action(
    action_id: str,
    req: ResponseApprovalRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> ResponseActionRead:
    """
    Human analyst processes approval decision (APPROVE, REJECT, MODIFY).
    Validates single-use cryptographic token, consumes nonce, and dispatches mock adapter execution.
    """
    user_role = current_user.roles[0].name if current_user.roles else "SOC_ANALYST"
    return response_service.handle_approval_decision(
        db=db,
        action_id=action_id,
        approval_req=req,
        user_id=current_user.id,
        username=current_user.username,
        user_role=user_role,
    )


@router.post("/actions/{action_id}/rollback", response_model=ResponseActionRead)
def rollback_action(
    action_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> ResponseActionRead:
    """Rollback an executed containment action (e.g. reconnect endpoint, unblock IP, enable account)."""
    user_role = current_user.roles[0].name if current_user.roles else "SOC_ANALYST"
    return response_service.rollback_action(
        db=db,
        action_id=action_id,
        user_id=current_user.id,
        username=current_user.username,
        user_role=user_role,
    )


@router.post("/incidents/{incident_id}/recommendations", response_model=List[ResponseActionRead])
def generate_recommendations(
    incident_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])
    ),
) -> List[ResponseActionRead]:
    """Generates policy-governed containment recommendations for an incident."""
    return response_service.generate_recommendations_for_incident(
        db=db,
        incident_id=incident_id,
        user_id=current_user.id,
    )


@router.get("/adapters/live-state", response_model=Dict[str, Any])
def get_adapters_live_state(
    current_user: User = Depends(
        require_roles([RoleEnum.SOC_ANALYST, RoleEnum.SOC_MANAGER, RoleEnum.ADMIN, RoleEnum.AUDITOR])
    ),
) -> Dict[str, Any]:
    """Inspect live containment state across simulated EDR, Firewall, IAM, and Endpoint layers."""
    return mock_adapters.get_live_state()


@router.post("/adapters/reset", response_model=Dict[str, str])
def reset_adapters_state(
    current_user: User = Depends(require_roles([RoleEnum.SOC_MANAGER, RoleEnum.ADMIN])),
) -> Dict[str, str]:
    """Reset all mock containment state to baseline."""
    mock_adapters.reset_state()
    return {"status": "SUCCESS", "message": "All mock response adapter states have been cleared."}
