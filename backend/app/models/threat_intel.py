from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Float, DateTime, JSON
from app.db.base import Base


class ThreatIntelRecord(Base):
    """
    Threat Intelligence indicator with explicit provenance, trust ratings, and confidence decay.
    Supports IOC types: IP, domain, URL, and hash.
    """
    __tablename__ = "threat_intel_records"

    id = Column(Integer, primary_key=True, index=True)
    indicator = Column(String(512), index=True, nullable=False)
    ioc_type = Column(String(32), index=True, nullable=False)  # ip, domain, url, hash
    threat_type = Column(String(64), index=True, nullable=False)  # c2_server, malware, credential_harvester, scanner
    threat_actor = Column(String(128), nullable=True, index=True)
    campaign = Column(String(128), nullable=True)
    confidence = Column(Float, default=0.8, nullable=False)  # 0.0 - 1.0
    trust_rating = Column(
        String(32),
        default="HIGH",
        nullable=False,
        index=True,
    )  # VERIFIED_AUTHORITATIVE, HIGH, MEDIUM, LOW, UNTRUSTED_COMMUNITY
    source = Column(String(128), nullable=False)
    tags = Column(JSON, default=list)
    description = Column(Text, nullable=True)
    first_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    last_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    raw_data = Column(JSON, default=dict)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
