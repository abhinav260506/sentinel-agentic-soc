from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Float, Boolean, DateTime, JSON
from app.db.base import Base


class KnowledgeDocument(Base):
    """
    Parent knowledge document across cybersecurity collections:
    - mitre_attack
    - soc_playbook
    - detection_rule
    - security_policy
    - threat_report
    - historical_incident
    """
    __tablename__ = "knowledge_documents"

    id = Column(Integer, primary_key=True, index=True)
    document_id = Column(String(64), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False, index=True)
    collection = Column(String(64), nullable=False, index=True)
    source = Column(String(128), nullable=False, index=True)
    author = Column(String(128), nullable=True)
    version = Column(String(32), default="1.0", nullable=False)
    trust_level = Column(
        String(32),
        default="VERIFIED_AUTHORITATIVE",
        nullable=False,
        index=True,
    )  # VERIFIED_AUTHORITATIVE, INTERNAL, UNTRUSTED_COMMUNITY
    raw_content = Column(Text, nullable=False)
    metadata_json = Column(JSON, default=dict)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    updated_at = Column(
        DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class KnowledgeChunk(Base):
    """
    Vector-indexed text chunk belonging to a KnowledgeDocument.
    Preserves strict provenance: source, document_id, section, timestamp, version, confidence.
    """
    __tablename__ = "knowledge_chunks"

    id = Column(Integer, primary_key=True, index=True)
    chunk_id = Column(String(64), unique=True, index=True, nullable=False)
    document_id = Column(String(64), index=True, nullable=False)
    collection = Column(String(64), index=True, nullable=False)
    section = Column(String(255), nullable=False)
    chunk_index = Column(Integer, default=0, nullable=False)
    content = Column(Text, nullable=False)
    embedding = Column(JSON, nullable=True)  # Normalized dense vector floats
    token_count = Column(Integer, default=0)
    source = Column(String(128), nullable=False)
    version = Column(String(32), default="1.0", nullable=False)
    confidence = Column(Float, default=1.0, nullable=False)
    trust_level = Column(String(32), default="VERIFIED_AUTHORITATIVE", nullable=False)
    metadata_json = Column(JSON, default=dict)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
