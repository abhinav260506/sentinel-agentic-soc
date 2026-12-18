import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, DateTime, Text, JSON
from app.db.base import Base


class AnalystFeedback(Base):
    """
    Immutable audit record of human SOC analyst feedback.
    Tracks False Positive / True Positive verdicts, risk score overrides,
    and technique corrections to continuously tune rule confidence and agent reasoning weights.
    """
    __tablename__ = "analyst_feedback"

    id = Column(Integer, primary_key=True, index=True)
    feedback_id = Column(
        String(64),
        unique=True,
        index=True,
        default=lambda: f"FBK-{uuid.uuid4().hex[:10].upper()}",
        nullable=False,
    )
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    # Actor identity
    analyst_id = Column(Integer, nullable=True)
    analyst_username = Column(String(128), default="analyst", nullable=False, index=True)

    # Feedback target
    target_type = Column(String(32), nullable=False, index=True)  # "ALERT", "INCIDENT", "RULE"
    target_id = Column(String(128), nullable=False, index=True)    # Alert ID, Incident ID, or Rule ID
    rule_id = Column(String(64), nullable=True, index=True)        # Associated detection rule ID

    # Verdict & Tuning Signal
    feedback_type = Column(String(64), nullable=False, index=True)
    # Types: "FALSE_POSITIVE", "TRUE_POSITIVE", "BENIGN_POSITIVE", "RISK_SCORE_ADJUSTMENT", "TECHNIQUE_CORRECTION"

    original_value = Column(String(255), nullable=True)   # e.g. "UNDECIDED" or "85.0"
    adjusted_value = Column(String(255), nullable=False)  # e.g. "FALSE_POSITIVE" or "40.0"

    confidence_delta = Column(Float, default=0.0, nullable=False)
    notes = Column(Text, nullable=True)
    metadata_json = Column(JSON, default=dict, nullable=False)
