import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Float, Boolean, DateTime, ForeignKey, JSON
from app.db.base import Base


class ResponseAction(Base):
    """
    Response Action Record:
    Tracks lifecycle of containment & remediation actions proposed by AI agents
    or requested by analysts. Enforces policy requirements, human approval tokens,
    and mock adapter execution receipts.
    """
    __tablename__ = "response_actions"

    id = Column(Integer, primary_key=True, index=True)
    action_id = Column(
        String(64),
        unique=True,
        index=True,
        default=lambda: f"ACT-{uuid.uuid4().hex[:10].upper()}",
        nullable=False,
    )
    incident_id = Column(String(64), index=True, nullable=False)
    action_type = Column(
        String(64),
        index=True,
        nullable=False,
    )  # ISOLATE_ENDPOINT, DISABLE_USER, BLOCK_IP, BLOCK_DOMAIN, TERMINATE_PROCESS, REVOKE_TOKENS, QUARANTINE_FILE
    target = Column(String(255), index=True, nullable=False)
    reason = Column(Text, nullable=False)
    evidence_ids = Column(JSON, default=list, nullable=False)
    confidence = Column(Float, default=0.8, nullable=False)
    risk_score = Column(Float, default=70.0, nullable=False)
    expected_impact = Column(Text, nullable=False)
    reversibility = Column(
        String(32),
        default="EASILY_REVERSIBLE",
        nullable=False,
    )  # EASILY_REVERSIBLE, MODERATE, IRREVERSIBLE
    autonomy_level = Column(
        String(32),
        default="LEVEL_2_HUMAN_APPROVAL",
        nullable=False,
    )
    requires_approval = Column(Boolean, default=True, nullable=False)
    status = Column(
        String(32),
        default="PENDING_APPROVAL",
        nullable=False,
        index=True,
    )  # PROPOSED, PENDING_APPROVAL, APPROVED, REJECTED, MODIFIED, EXECUTING, EXECUTED, FAILED, ROLLED_BACK

    # Cryptographic Single-Use Approval Nonce Token
    approval_token = Column(String(128), nullable=True, index=True)
    approved_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    approved_by_username = Column(String(64), nullable=True)
    approval_notes = Column(Text, nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)

    # Execution & Verification
    execution_receipt = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class ResponsePolicy(Base):
    """
    Policy Engine Rule:
    Controls what actions agents may recommend or execute, specifying approval
    requirements, risk thresholds, and minimum authorized approver roles.
    """
    __tablename__ = "response_policies"

    id = Column(Integer, primary_key=True, index=True)
    policy_id = Column(
        String(64),
        unique=True,
        index=True,
        default=lambda: f"POL-{uuid.uuid4().hex[:8].upper()}",
        nullable=False,
    )
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)
    action_type = Column(String(64), index=True, nullable=False)
    target_type = Column(String(32), nullable=False)  # host, user, ip, domain, process, file
    min_risk_threshold = Column(Float, default=0.0, nullable=False)
    requires_approval = Column(Boolean, default=True, nullable=False)
    min_approver_role = Column(String(32), default="SOC_ANALYST", nullable=False)  # SOC_ANALYST, SOC_MANAGER, ADMIN
    is_enabled = Column(Boolean, default=True, nullable=False)
    conditions = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
