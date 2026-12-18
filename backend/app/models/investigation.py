import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from app.db.base import Base


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True, index=True)
    investigation_id = Column(
        String(64),
        unique=True,
        index=True,
        default=lambda: f"INV-{uuid.uuid4().hex[:12].upper()}",
        nullable=False,
    )
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(50), default="RUNNING", nullable=False)  # RUNNING, COMPLETED, FAILED, TIMEOUT, NEEDS_REVIEW

    # Agent Synthesis Artifacts
    hypotheses = Column(JSON, default=list, nullable=False)
    findings = Column(JSON, default=list, nullable=False)
    threat_intel = Column(JSON, default=dict, nullable=False)
    mitre_mapping = Column(JSON, default=list, nullable=False)
    evidence_validation = Column(JSON, default=dict, nullable=False)
    risk_assessment = Column(JSON, default=dict, nullable=False)
    final_report = Column(JSON, default=dict, nullable=False)

    # Auditing & Budgeting
    trace = Column(JSON, default=list, nullable=False)
    budget_usage = Column(JSON, default=dict, nullable=False)

    # Timing
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    execution_time_ms = Column(Float, default=0.0, nullable=False)

    # Relationship
    incident = relationship("Incident", backref="investigations")
