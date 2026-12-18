from enum import Enum
from pydantic import BaseModel, Field, ConfigDict, model_validator
from typing import Optional, Dict, Any, List
from datetime import datetime, timezone


class AlertStatusEnum(str, Enum):
    NEW = "NEW"
    TRIAGING = "TRIAGING"
    INVESTIGATING = "INVESTIGATING"
    ESCALATED = "ESCALATED"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class AlertSourceEnum(str, Enum):
    DETERMINISTIC_RULE = "deterministic_rule"
    IOC_MATCH = "ioc_match"
    BEHAVIORAL_SEQUENCE = "behavioral_sequence"
    ML_ANOMALY = "ml_anomaly"


class AlertBase(BaseModel):
    title: str = Field(..., max_length=255)
    description: Optional[str] = Field(None, max_length=1000)
    severity: str = Field("MEDIUM", description="INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL")
    status: AlertStatusEnum = Field(AlertStatusEnum.NEW)
    confidence: int = Field(80, ge=0, le=100)
    source: str = Field("deterministic_rule", description="deterministic_rule, ioc_match, behavioral_sequence, ml_anomaly")
    detection_rule: str = Field(..., max_length=100)

    # Forensic context & entities
    entities: Optional[Dict[str, Any]] = Field(default_factory=lambda: {"users": [], "hosts": [], "ips": [], "processes": []})
    evidence: Optional[Dict[str, Any]] = Field(default_factory=dict)
    
    # ML detection metrics
    ml_score: Optional[float] = None
    model_version: Optional[str] = None

    # Backward compatibility
    source_rule: Optional[str] = None
    entity_id: Optional[str] = None
    incident_id: Optional[int] = None
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)


class AlertCreate(AlertBase):
    alert_id: Optional[str] = None
    timestamp: Optional[datetime] = None


class AlertUpdate(BaseModel):
    status: Optional[AlertStatusEnum] = None
    severity: Optional[str] = None
    incident_id: Optional[int] = None
    confidence: Optional[int] = None
    description: Optional[str] = None


class AlertStatusUpdate(BaseModel):
    status: AlertStatusEnum
    reason: Optional[str] = Field(None, max_length=500)


class AlertRead(AlertBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: str
    timestamp: datetime
    created_at: datetime

    @model_validator(mode="before")
    @classmethod
    def extract_from_orm(cls, data: Any) -> Any:
        if hasattr(data, "metadata_json"):
            return {
                "id": getattr(data, "id", 0),
                "alert_id": getattr(data, "alert_id", ""),
                "timestamp": getattr(data, "timestamp", datetime.now(timezone.utc)),
                "created_at": getattr(data, "created_at", datetime.now(timezone.utc)),
                "title": getattr(data, "title", ""),
                "description": getattr(data, "description", None),
                "severity": getattr(data, "severity", "MEDIUM"),
                "status": getattr(data, "status", AlertStatusEnum.NEW),
                "confidence": getattr(data, "confidence", 80),
                "source": getattr(data, "source", "deterministic_rule"),
                "detection_rule": getattr(data, "detection_rule", getattr(data, "source_rule", "")),
                "entities": getattr(data, "entities", {}) or {},
                "evidence": getattr(data, "evidence", {}) or {},
                "ml_score": getattr(data, "ml_score", None),
                "model_version": getattr(data, "model_version", None),
                "source_rule": getattr(data, "source_rule", getattr(data, "detection_rule", "")),
                "entity_id": getattr(data, "entity_id", None),
                "incident_id": getattr(data, "incident_id", None),
                "metadata": getattr(data, "metadata_json", {}) or {},
            }
        return data


class AlertFilter(BaseModel):
    severity: Optional[str] = None
    status: Optional[AlertStatusEnum] = None
    source: Optional[str] = None
    detection_rule: Optional[str] = None
    detection_type: Optional[str] = None
    entity: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    mitre_technique: Optional[str] = None
    min_confidence: Optional[int] = None
    max_confidence: Optional[int] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    skip: int = Field(0, ge=0)
    limit: int = Field(50, ge=1, le=1000)

