import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, Float, String, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from app.db.base import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), unique=True, index=True, default=lambda: str(uuid.uuid4()), nullable=False)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    title = Column(String(255), nullable=False)
    description = Column(String(1000), nullable=True)
    severity = Column(String(50), default="MEDIUM", nullable=False)  # LOW, MEDIUM, HIGH, CRITICAL
    status = Column(String(50), default="NEW", nullable=False)       # NEW, TRIAGING, INVESTIGATING, ESCALATED, CONFIRMED, FALSE_POSITIVE, RESOLVED, CLOSED
    
    confidence = Column(Integer, default=80, nullable=False)        # 0-100 score
    source = Column(String(100), default="deterministic_rule", nullable=False) # deterministic_rule, ioc_match, behavioral_sequence, ml_anomaly
    detection_rule = Column(String(100), index=True, nullable=False)
    
    # Forensic context & entities
    entities = Column(JSON, nullable=True)                          # {"users": [], "hosts": [], "ips": [], "processes": []}
    evidence = Column(JSON, nullable=True)                          # {"matched_event_ids": [], "details": ...}
    
    # ML detection metrics
    ml_score = Column(Float, nullable=True)
    model_version = Column(String(50), nullable=True)

    # Legacy & Correlation Fields
    source_rule = Column(String(100), index=True, nullable=True)    # alias for detection_rule
    entity_id = Column(String(255), index=True, nullable=True)      # primary entity key (e.g. user:alice)
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    incident = relationship("Incident", back_populates="alerts")
    metadata_json = Column(JSON, nullable=True)
