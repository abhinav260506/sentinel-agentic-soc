from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, DateTime, JSON, Index, Text
from app.db.base import Base


class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(100), unique=True, index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), index=True, default=lambda: datetime.now(timezone.utc), nullable=False)
    event_type = Column(String(100), index=True, nullable=False)
    source = Column(String(100), index=True, nullable=False)
    severity = Column(String(50), default="INFORMATIONAL", nullable=False)

    # Entity & Identity Dimensions
    host = Column(String(100), index=True, nullable=True)
    user = Column(String(100), index=True, nullable=True)
    source_ip = Column(String(50), index=True, nullable=True)
    destination_ip = Column(String(50), index=True, nullable=True)
    dest_ip = Column(String(50), nullable=True)  # Backward-compatibility alias
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(50), nullable=True)

    # Process & Execution Dimensions
    process_name = Column(String(255), nullable=True)
    process_id = Column(Integer, nullable=True)
    parent_process = Column(String(255), nullable=True)
    command_line = Column(Text, nullable=True)

    # File & Resource Dimensions
    file_hash = Column(String(128), index=True, nullable=True)
    file_path = Column(String(1000), nullable=True)
    domain = Column(String(255), index=True, nullable=True)
    url = Column(String(2000), nullable=True)

    # Action & State
    action = Column(String(50), nullable=True)  # ALLOWED, BLOCKED, LOGGED_IN, etc.
    status = Column(String(50), nullable=True)  # SUCCESS, FAILURE, ATTEMPTED, etc.

    # Payloads & Trust
    raw_event = Column(JSON, nullable=True)
    raw_data = Column(JSON, nullable=True)  # Backward-compatibility alias
    normalized_data = Column(JSON, nullable=True)
    metadata_json = Column(JSON, nullable=True)
    trust_level = Column(String(50), default="UNTRUSTED", index=True, nullable=False)
    dedup_hash = Column(String(64), index=True, nullable=True)

    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    __table_args__ = (
        Index("ix_security_events_host_timestamp", "host", "timestamp"),
        Index("ix_security_events_user_timestamp", "user", "timestamp"),
        Index("ix_security_events_source_type", "source", "event_type"),
        Index("ix_security_events_dedup", "dedup_hash"),
    )
