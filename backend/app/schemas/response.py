from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict


class ContributingFactorItem(BaseModel):
    factor_name: str
    raw_value: float
    weight: float
    weighted_score: float
    description: str


class RiskEvaluationRequest(BaseModel):
    incident_id: Optional[str] = None
    detection_confidence: Optional[float] = Field(None, ge=0.0, le=1.0)
    behavioral_score: Optional[float] = Field(None, ge=0.0, le=1.0)
    threat_intel_confidence: Optional[float] = Field(None, ge=0.0, le=1.0)
    asset_criticality: Optional[float] = Field(None, ge=0.0, le=1.0)
    user_privilege: Optional[float] = Field(None, ge=0.0, le=1.0)
    attack_stage: Optional[str] = Field(None, description="Tactic name e.g. Initial Access, Credential Access, C2, Impact")
    correlated_alerts_count: Optional[int] = Field(None, ge=0)
    assets: Optional[List[str]] = Field(default_factory=list)
    users: Optional[List[str]] = Field(default_factory=list)


class RiskEvaluationResponse(BaseModel):
    risk_score: float = Field(..., ge=0.0, le=100.0, description="Calculated deterministic risk score (0-100)")
    severity: str = Field(..., description="LOW, MEDIUM, HIGH, CRITICAL")
    confidence: float = Field(..., ge=0.0, le=1.0)
    business_impact: str = Field(..., description="LOW, MEDIUM, HIGH, CRITICAL")
    contributing_factors: List[ContributingFactorItem]
    mitre_stages: List[str] = Field(default_factory=list)
    evaluation_timestamp: str


class PolicyEvaluationRequest(BaseModel):
    action_type: str
    target: str
    target_type: str = "host"  # host, user, ip, domain, process, file
    risk_score: float = 70.0
    autonomy_level: Optional[str] = None


class PolicyEvaluationResponse(BaseModel):
    action_type: str
    target: str
    is_permitted: bool
    requires_human_approval: bool
    policy_verdict: str  # PERMITTED_WITH_APPROVAL, DENIED_BY_POLICY, AUTO_EXECUTE_PERMITTED, ACTION_BLOCKED_AUTONOMY_LEVEL
    reasons: List[str]
    min_approver_role: str  # SOC_ANALYST, SOC_MANAGER, ADMIN
    is_protected_target: bool
    autonomy_level: str


class ResponseActionCreate(BaseModel):
    incident_id: str
    action_type: str
    target: str
    reason: str
    evidence_ids: List[str] = Field(default_factory=list)
    confidence: float = 0.85
    risk_score: float = 75.0
    expected_impact: Optional[str] = None
    reversibility: str = "EASILY_REVERSIBLE"


class ResponseActionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    action_id: str
    incident_id: str
    action_type: str
    target: str
    reason: str
    evidence_ids: List[str]
    confidence: float
    risk_score: float
    expected_impact: str
    reversibility: str
    autonomy_level: str
    requires_approval: bool
    status: str
    approval_token: Optional[str] = None
    approved_by_id: Optional[int] = None
    approved_by_username: Optional[str] = None
    approval_notes: Optional[str] = None
    approved_at: Optional[datetime] = None
    execution_receipt: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class ResponseApprovalRequest(BaseModel):
    decision: str = Field(..., description="APPROVE, REJECT, or MODIFY")
    approval_token: str
    approval_notes: Optional[str] = None
    modified_target: Optional[str] = None
    modified_reason: Optional[str] = None


class ActionExecutionReceipt(BaseModel):
    action_id: str
    adapter_name: str
    target: str
    status: str  # SUCCESS, FAILED, VERIFIED
    execution_timestamp: str
    latency_ms: float
    output_summary: str
    rollback_supported: bool
    verification_check: Dict[str, Any] = Field(default_factory=dict)


class AutonomyLevelUpdate(BaseModel):
    autonomy_level: str  # LEVEL_0_OBSERVE, LEVEL_1_RECOMMEND, LEVEL_2_HUMAN_APPROVAL, LEVEL_3_CONTROLLED_AUTONOMOUS
    reason: str
