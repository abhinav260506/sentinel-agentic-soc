import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from app.db.base import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(
        String(64),
        unique=True,
        index=True,
        default=lambda: f"INC-{uuid.uuid4().hex[:12].upper()}",
        nullable=False,
    )
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    first_seen = Column(DateTime(timezone=True), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)

    title = Column(String(255), nullable=False)
    summary = Column(String(2000), nullable=True)
    investigation_summary = Column(String(4000), nullable=True)
    severity = Column(String(50), default="HIGH", nullable=False)       # LOW, MEDIUM, HIGH, CRITICAL
    priority = Column(String(20), default="P2", nullable=False)         # P1, P2, P3, P4
    status = Column(String(50), default="OPEN", nullable=False)         # NEW, OPEN, INVESTIGATING, CONTAINED, RESOLVED, CLOSED, FALSE_POSITIVE
    
    risk_score = Column(Float, default=75.0, nullable=False)           # 0.0 - 100.0
    confidence_score = Column(Float, default=85.0, nullable=False)     # 0.0 - 100.0

    assigned_to_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assignee = relationship("User", back_populates="assigned_incidents")

    alerts = relationship("Alert", back_populates="incident")

    # Forensic & Correlation Entities
    affected_assets = Column(JSON, default=list, nullable=False)        # ["WKSTN-01.corp.internal", ...]
    affected_users = Column(JSON, default=list, nullable=False)         # ["alice", ...]
    indicators = Column(JSON, default=list, nullable=False)             # [{"type": "ip", "value": "..."}, ...]
    techniques = Column(JSON, default=list, nullable=False)             # ["T1110.001", "T1059.001", ...]
    evidence = Column(JSON, default=dict, nullable=False)               # {"matched_alert_ids": [...], "forensics": ...}
    
    # Graphs & Timelines
    attack_timeline = Column(JSON, default=list, nullable=False)        # [{"timestamp": "...", "stage": "...", "description": "..."}]
    attack_graph = Column(JSON, default=dict, nullable=False)           # {"nodes": [...], "edges": [...]}
    
    # Recommendations, Notes & Verdicts
    recommended_actions = Column(JSON, default=list, nullable=False)    # [{"action": "...", "requires_approval": true}]
    analyst_notes = Column(JSON, default=list, nullable=False)          # [{"id": "...", "author": "...", "text": "...", "timestamp": "..."}]
    analyst_verdict = Column(String(50), default="UNDECIDED", nullable=False) # TRUE_POSITIVE, BENIGN_POSITIVE, FALSE_POSITIVE, UNDECIDED

    # Legacy & Backward-compatibility attributes
    mitre_tactics = Column(JSON, default=list, nullable=False)          # ["T1110", "T1059.001", ...]
    blast_radius = Column(JSON, default=dict, nullable=False)           # {"users": [], "hosts": [], "ips": []}
    timeline = Column(JSON, default=list, nullable=False)               # [{"time": "10:01", "event": "..."}]
