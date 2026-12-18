"""
Central Response Service for Autonomous Threat Detection.
Coordinates deterministic risk analysis, policy verification, single-use approval nonce tokens,
mock adapter execution, rollback workflows, and tamper-evident audit logging.
"""

import hmac
import hashlib
import uuid
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.models.response import ResponseAction
from app.models.incident import Incident
from app.repositories.response_repo import response_action_repo
from app.repositories.incident_repo import incident_repo
from app.schemas.response import (
    ResponseActionCreate,
    ResponseApprovalRequest,
    PolicyEvaluationRequest,
    RiskEvaluationRequest,
)
from app.services.risk_engine import risk_engine
from app.services.policy_engine import policy_engine
from app.services.audit_service import audit_service
from app.response.mock_adapters import mock_adapters

logger = get_logger(__name__)


def generate_single_use_token(action_id: str, target: str, action_type: str) -> str:
    """Generates cryptographic HMAC-SHA256 signed single-use nonce approval token."""
    nonce = uuid.uuid4().hex
    ts = int(datetime.now(timezone.utc).timestamp())
    payload = f"{action_id}:{target}:{action_type}:{nonce}:{ts}"
    secret = getattr(settings, "SECRET_KEY", "soc-autonomous-secret-token-key-2026")
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"APV-{nonce[:8]}-{sig[:24]}"


class ResponseService:
    """
    Response orchestration service enforcing zero-trust containment lifecycle.
    """

    def create_action(
        self,
        db: Session,
        req: ResponseActionCreate,
        creator: str = "AGENT_RECOMMENDATION",
        operator_id: Optional[int] = None,
    ) -> ResponseAction:
        """
        Creates and evaluates a response action against Policy Engine.
        Generates single-use approval nonce token if human approval is required.
        """
        action_id = f"ACT-{uuid.uuid4().hex[:10].upper()}"

        # 1. Policy Evaluation
        pol_req = PolicyEvaluationRequest(
            action_type=req.action_type,
            target=req.target,
            risk_score=req.risk_score,
            autonomy_level=policy_engine.get_current_autonomy_level(),
        )
        pol_res = policy_engine.evaluate_policy(pol_req)

        expected_impact = req.expected_impact or f"Automated response targeting {req.target}"
        approval_token = None
        action_status = "PENDING_APPROVAL"
        requires_approval = True
        execution_receipt = {}

        if not pol_res.is_permitted:
            action_status = "REJECTED_BY_POLICY"
            requires_approval = False
            execution_receipt = {
                "policy_verdict": pol_res.policy_verdict,
                "reasons": pol_res.reasons,
                "denied_at": datetime.now(timezone.utc).isoformat(),
            }

        elif pol_res.policy_verdict == "ACTION_BLOCKED_AUTONOMY_LEVEL":
            action_status = "BLOCKED_BY_AUTONOMY"
            requires_approval = False
            execution_receipt = {
                "policy_verdict": pol_res.policy_verdict,
                "autonomy_level": pol_res.autonomy_level,
                "reasons": pol_res.reasons,
            }

        elif pol_res.policy_verdict == "AUTO_EXECUTE_PERMITTED":
            requires_approval = False
            try:
                receipt = mock_adapters.execute_action(
                    action_type=req.action_type,
                    target=req.target,
                    parameters={"incident_id": req.incident_id, "reason": req.reason},
                    action_id=action_id,
                    operator="AUTONOMOUS_POLICY_EXECUTION",
                )
                action_status = "EXECUTED"
                execution_receipt = receipt.model_dump()
            except Exception as e:
                action_status = "FAILED"
                execution_receipt = {"error": str(e), "failed_at": datetime.now(timezone.utc).isoformat()}

        else:
            # Requires human approval
            requires_approval = True
            action_status = "PENDING_APPROVAL"
            approval_token = generate_single_use_token(action_id, req.target, req.action_type)

        action = ResponseAction(
            action_id=action_id,
            incident_id=req.incident_id,
            action_type=req.action_type.upper(),
            target=req.target,
            reason=req.reason,
            evidence_ids=req.evidence_ids,
            confidence=req.confidence,
            risk_score=req.risk_score,
            expected_impact=expected_impact,
            reversibility=req.reversibility,
            autonomy_level=pol_res.autonomy_level,
            requires_approval=requires_approval,
            status=action_status,
            approval_token=approval_token,
            execution_receipt=execution_receipt,
        )

        db.add(action)
        db.commit()
        db.refresh(action)

        # Audit Trail
        audit_service.log_action(
            db=db,
            action="RESPONSE_ACTION_PROPOSED",
            resource_type="RESPONSE_ACTION",
            resource_id=action.action_id,
            user_id=operator_id,
            details={
                "incident_id": req.incident_id,
                "action_type": action.action_type,
                "target": action.target,
                "status": action.status,
                "policy_verdict": pol_res.policy_verdict,
                "requires_approval": requires_approval,
            },
        )

        return action

    def handle_approval_decision(
        self,
        db: Session,
        action_id: str,
        approval_req: ResponseApprovalRequest,
        user_id: int,
        username: str,
        user_role: str = "SOC_ANALYST",
    ) -> ResponseAction:
        """
        Processes human analyst approval, modification, or rejection.
        Strictly validates single-use cryptographic token, role permissions, and safety shields.
        """
        action = response_action_repo.get_by_action_id(db, action_id)
        if not action:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Response action '{action_id}' not found.",
            )

        if action.status != "PENDING_APPROVAL":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Action '{action_id}' is in '{action.status}' state, not PENDING_APPROVAL.",
            )

        # Cryptographic Token Anti-Replay & Anti-Forgery Check
        if not action.approval_token or action.approval_token.strip() != approval_req.approval_token.strip():
            audit_service.log_action(
                db=db,
                action="SECURITY_APPROVAL_TOKEN_FORGERY_ATTEMPT",
                resource_type="RESPONSE_ACTION",
                resource_id=action_id,
                user_id=user_id,
                details={"provided_token": approval_req.approval_token, "operator": username},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid, expired, or forged approval token. Human approval rejected.",
            )

        # Role & Crown Jewel Permission Safeguards
        pol_check = policy_engine.evaluate_policy(
            PolicyEvaluationRequest(
                action_type=action.action_type,
                target=action.target,
                risk_score=action.risk_score,
            )
        )
        if pol_check.min_approver_role in ["SOC_MANAGER", "ADMIN"]:
            if user_role not in ["SOC_MANAGER", "ADMIN", "SUPER_ADMIN"]:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Action '{action.action_type}' against protected asset '{action.target}' "
                        f"requires minimum role '{pol_check.min_approver_role}'. Current role: '{user_role}'."
                    ),
                )

        decision = approval_req.decision.strip().upper()
        now = datetime.now(timezone.utc)

        # Immediately consume approval token to prevent replay
        action.approval_token = None
        action.approved_by_id = user_id
        action.approved_by_username = username
        action.approved_at = now

        if decision == "REJECT":
            action.status = "REJECTED_BY_ANALYST"
            action.approval_notes = approval_req.approval_notes or "Rejected by analyst."
            db.commit()
            db.refresh(action)

            audit_service.log_action(
                db=db,
                action="RESPONSE_ACTION_REJECTED",
                resource_type="RESPONSE_ACTION",
                resource_id=action_id,
                user_id=user_id,
                details={"operator": username, "notes": action.approval_notes},
            )
            return action

        elif decision == "MODIFY":
            new_target = approval_req.modified_target.strip() if approval_req.modified_target else action.target
            new_reason = approval_req.modified_reason.strip() if approval_req.modified_reason else action.reason

            # Re-evaluate safety shields on modified target
            mod_policy = policy_engine.evaluate_policy(
                PolicyEvaluationRequest(action_type=action.action_type, target=new_target)
            )
            if not mod_policy.is_permitted:
                action.status = "REJECTED_BY_POLICY"
                action.approval_notes = f"Modified target '{new_target}' rejected: {', '.join(mod_policy.reasons)}"
                db.commit()
                db.refresh(action)
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Modified target rejected by policy: {', '.join(mod_policy.reasons)}",
                )

            receipt = mock_adapters.execute_action(
                action_type=action.action_type,
                target=new_target,
                parameters={"incident_id": action.incident_id, "reason": new_reason},
                action_id=action.action_id,
                operator=username,
            )
            action.target = new_target
            action.reason = new_reason
            action.status = "EXECUTED"
            action.approval_notes = f"Modified & Approved by {username}: {approval_req.approval_notes or 'OK'}"
            action.execution_receipt = receipt.model_dump()
            db.commit()
            db.refresh(action)

            audit_service.log_action(
                db=db,
                action="RESPONSE_ACTION_MODIFIED_AND_EXECUTED",
                resource_type="RESPONSE_ACTION",
                resource_id=action_id,
                user_id=user_id,
                details={"operator": username, "new_target": new_target, "receipt_status": receipt.status},
            )
            return action

        elif decision == "APPROVE":
            receipt = mock_adapters.execute_action(
                action_type=action.action_type,
                target=action.target,
                parameters={"incident_id": action.incident_id, "reason": action.reason},
                action_id=action.action_id,
                operator=username,
            )
            action.status = "EXECUTED"
            action.approval_notes = approval_req.approval_notes or "Approved by analyst."
            action.execution_receipt = receipt.model_dump()
            db.commit()
            db.refresh(action)

            audit_service.log_action(
                db=db,
                action="RESPONSE_ACTION_APPROVED_AND_EXECUTED",
                resource_type="RESPONSE_ACTION",
                resource_id=action_id,
                user_id=user_id,
                details={"operator": username, "target": action.target, "receipt_status": receipt.status},
            )
            return action

        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid decision '{approval_req.decision}'. Must be APPROVE, REJECT, or MODIFY.",
            )

    def rollback_action(
        self,
        db: Session,
        action_id: str,
        user_id: int,
        username: str,
        user_role: str = "SOC_ANALYST",
    ) -> ResponseAction:
        """
        Rolls back a previously executed response action via mock adapter compensation.
        """
        action = response_action_repo.get_by_action_id(db, action_id)
        if not action:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Response action '{action_id}' not found.",
            )

        if action.status != "EXECUTED":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Action '{action_id}' has status '{action.status}'. Only EXECUTED actions can be rolled back.",
            )

        try:
            rollback_receipt = mock_adapters.rollback_action(
                action_type=action.action_type,
                target=action.target,
                parameters={"incident_id": action.incident_id},
                action_id=action.action_id,
                operator=username,
            )
        except ValueError as ve:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(ve))

        action.status = "ROLLED_BACK"
        receipt_data = dict(action.execution_receipt or {})
        receipt_data["rollback"] = rollback_receipt.model_dump()
        action.execution_receipt = receipt_data
        action.approval_notes = f"{action.approval_notes or ''} | Rolled back by {username} at {datetime.now(timezone.utc).isoformat()}"

        db.commit()
        db.refresh(action)

        audit_service.log_action(
            db=db,
            action="RESPONSE_ACTION_ROLLED_BACK",
            resource_type="RESPONSE_ACTION",
            resource_id=action_id,
            user_id=user_id,
            details={"operator": username, "target": action.target, "action_type": action.action_type},
        )

        return action

    def generate_recommendations_for_incident(
        self,
        db: Session,
        incident_id: str,
        user_id: Optional[int] = None,
    ) -> List[ResponseAction]:
        """
        Generates deterministic containment recommendations for an incident using multi-factor Risk Engine.
        """
        incident = incident_repo.get_by_incident_id(db, incident_id)
        if not incident:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Incident '{incident_id}' not found.")

        # Determine factors from incident
        hosts = [incident.affected_hosts] if isinstance(incident.affected_hosts, str) else list(incident.affected_hosts or [])
        users = [incident.affected_users] if isinstance(incident.affected_users, str) else list(incident.affected_users or [])

        # Calculate deterministic risk score
        risk_req = RiskEvaluationRequest(
            incident_id=incident_id,
            detection_confidence=0.90,
            behavioral_score=0.82,
            threat_intel_confidence=0.88,
            attack_stage="Lateral Movement",
            correlated_alerts_count=max(1, len(hosts) + len(users)),
            assets=hosts,
            users=users,
        )
        risk_res = risk_engine.calculate_risk(risk_req)

        actions_created: List[ResponseAction] = []

        # 1. Propose endpoint isolation if host identified
        for h in hosts:
            if h and h.strip():
                act_req = ResponseActionCreate(
                    incident_id=incident_id,
                    action_type="ISOLATE_ENDPOINT",
                    target=h.strip(),
                    reason=f"Host compromised during multi-stage incident '{incident.title}' (Risk Score: {risk_res.risk_score}).",
                    evidence_ids=incident.evidence_list or [],
                    confidence=risk_res.confidence,
                    risk_score=risk_res.risk_score,
                    expected_impact=f"Network restricted to remediation on {h}.",
                    reversibility="EASILY_REVERSIBLE",
                )
                action = self.create_action(db, act_req, creator="RISK_ENGINE_RECOMMENDATION", operator_id=user_id)
                actions_created.append(action)

                # Also propose forensic evidence collection (low impact)
                act_forensic = ResponseActionCreate(
                    incident_id=incident_id,
                    action_type="COLLECT_FORENSICS",
                    target=h.strip(),
                    reason=f"Preserve memory and event log evidence for '{incident_id}' on {h}.",
                    evidence_ids=[],
                    confidence=1.0,
                    risk_score=risk_res.risk_score,
                    expected_impact="Collect triage package without interruption.",
                    reversibility="EASILY_REVERSIBLE",
                )
                act_f = self.create_action(db, act_forensic, creator="RISK_ENGINE_RECOMMENDATION", operator_id=user_id)
                actions_created.append(act_f)

        # 2. Propose user disablement and token reset if user identified
        for u in users:
            if u and u.strip():
                act_user = ResponseActionCreate(
                    incident_id=incident_id,
                    action_type="DISABLE_USER",
                    target=u.strip(),
                    reason=f"Compromised credential containment for account '{u}' in incident '{incident.title}'.",
                    evidence_ids=incident.evidence_list or [],
                    confidence=risk_res.confidence,
                    risk_score=risk_res.risk_score,
                    expected_impact=f"Account {u} disabled and active tokens revoked.",
                    reversibility="EASILY_REVERSIBLE",
                )
                action_u = self.create_action(db, act_user, creator="RISK_ENGINE_RECOMMENDATION", operator_id=user_id)
                actions_created.append(action_u)

        return actions_created


response_service = ResponseService()
