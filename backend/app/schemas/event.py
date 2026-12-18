from enum import Enum
from typing import Optional, Dict, Any, List, Union
from datetime import datetime, timezone, timedelta
import uuid
import re
from pydantic import BaseModel, Field, ConfigDict, field_validator, model_validator


class TrustLevelEnum(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    EXTERNAL = "EXTERNAL"
    ANALYST_GENERATED = "ANALYST_GENERATED"
    SYSTEM_GENERATED = "SYSTEM_GENERATED"


def sanitize_string(val: Optional[str], max_len: Optional[int] = None) -> Optional[str]:
    """
    Defensive input sanitizer:
    - Strips null bytes (\x00) and dangerous control characters
    - Trims excess whitespace
    - Enforces max length with safe truncation flag
    """
    if val is None:
        return None
    # Strip null bytes and non-printable control characters (keep \t, \n, \r)
    cleaned = "".join(ch for ch in str(val) if ch in "\t\n\r" or ord(ch) >= 32)
    cleaned = cleaned.strip()
    if max_len and len(cleaned) > max_len:
        return cleaned[: max_len - 12] + " [TRUNCATED]"
    return cleaned


class SecurityEventBase(BaseModel):
    event_id: Optional[str] = Field(None, description="Unique client or system event ID")
    timestamp: Optional[datetime] = Field(None, description="Event occurrence time (UTC)")
    event_type: str = Field(..., min_length=1, max_length=100, description="Normalized event classification")
    source: str = Field(..., min_length=1, max_length=100, description="Telemetry generator source")
    severity: str = Field("INFORMATIONAL", max_length=50, description="INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL")

    # Identity & Network
    host: Optional[str] = Field(None, max_length=100)
    user: Optional[str] = Field(None, max_length=100)
    source_ip: Optional[str] = Field(None, max_length=50)
    destination_ip: Optional[str] = Field(None, max_length=50)
    source_port: Optional[int] = Field(None, ge=0, le=65535)
    destination_port: Optional[int] = Field(None, ge=0, le=65535)
    protocol: Optional[str] = Field(None, max_length=50)

    # Process & Execution
    process_name: Optional[str] = Field(None, max_length=255)
    process_id: Optional[int] = Field(None, ge=0)
    parent_process: Optional[str] = Field(None, max_length=255)
    command_line: Optional[str] = Field(None, max_length=4096)

    # File & Resource
    file_hash: Optional[str] = Field(None, max_length=128)
    file_path: Optional[str] = Field(None, max_length=1000)
    domain: Optional[str] = Field(None, max_length=255)
    url: Optional[str] = Field(None, max_length=2000)

    # Action & Status
    action: Optional[str] = Field(None, max_length=50)
    status: Optional[str] = Field(None, max_length=50)

    # Payloads & Trust
    raw_event: Optional[Dict[str, Any]] = Field(default_factory=dict)
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)
    trust_level: TrustLevelEnum = TrustLevelEnum.UNTRUSTED

    @field_validator("event_id", mode="before")
    @classmethod
    def validate_event_id(cls, v: Optional[str]) -> str:
        if not v:
            return str(uuid.uuid4())
        return sanitize_string(str(v), 100)

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_timestamp(cls, v: Any) -> datetime:
        now = datetime.now(timezone.utc)
        if v is None:
            return now

        if isinstance(v, str):
            try:
                # Support ISO strings with Z or offset
                v = datetime.fromisoformat(v.replace("Z", "+00:00"))
            except Exception:
                raise ValueError(f"Invalid ISO-8601 timestamp format: {v}")

        if not isinstance(v, datetime):
            raise ValueError("Timestamp must be a valid datetime or ISO-8601 string")

        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)

        # Defensive Check: Reject timestamps > 5 minutes in future (prevent forward-drift attacks)
        max_future = now + timedelta(minutes=5)
        if v > max_future:
            raise ValueError(f"Timestamp cannot be in the future (max allowed drift: +5 minutes): {v.isoformat()}")

        # Defensive Check: Reject timestamps older than 5 years
        max_past = now - timedelta(days=5 * 365)
        if v < max_past:
            raise ValueError(f"Timestamp is older than acceptable retention window (5 years): {v.isoformat()}")

        return v

    @field_validator("command_line", mode="before")
    @classmethod
    def sanitize_command_line(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return sanitize_string(str(v), max_len=4096)

    @field_validator("file_path", "url", "process_name", "host", "user", mode="before")
    @classmethod
    def sanitize_text_fields(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return sanitize_string(str(v), max_len=1000)

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Optional[str]) -> str:
        if not v:
            return "INFORMATIONAL"
        upper = str(v).upper()
        if upper in ["INFO", "INFORMATIONAL"]:
            return "INFORMATIONAL"
        if upper in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            return upper
        return "INFORMATIONAL"


class SecurityEventCreate(SecurityEventBase):
    pass


class SecurityEventBatchCreate(BaseModel):
    events: List[SecurityEventCreate] = Field(..., min_length=1, max_length=10000)


class BulkIngestRequest(BaseModel):
    events: List[Dict[str, Any]] = Field(..., min_length=1, max_length=10000)
    trust_level: Optional[TrustLevelEnum] = None


class BulkIngestResponse(BaseModel):
    status: str  # success, partial_success, failed
    accepted_count: int
    rejected_count: int
    duplicate_count: int
    errors: List[Dict[str, Any]] = []
    event_ids: List[str] = []


class SecurityEventRead(SecurityEventBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    timestamp: datetime
    created_at: datetime
    raw_data: Optional[Dict[str, Any]] = None
    dest_ip: Optional[str] = None

    @model_validator(mode="before")
    @classmethod
    def extract_from_orm(cls, data: Any) -> Any:
        if hasattr(data, "metadata_json"):
            # It's an ORM model instance; map metadata_json to metadata to prevent accessing SQLAlchemy MetaData()
            return {
                "id": getattr(data, "id", 0),
                "event_id": getattr(data, "event_id", ""),
                "timestamp": getattr(data, "timestamp", datetime.now(timezone.utc)),
                "event_type": getattr(data, "event_type", ""),
                "source": getattr(data, "source", ""),
                "severity": getattr(data, "severity", "INFORMATIONAL"),
                "host": getattr(data, "host", None),
                "user": getattr(data, "user", None),
                "source_ip": getattr(data, "source_ip", None),
                "destination_ip": getattr(data, "destination_ip", getattr(data, "dest_ip", None)),
                "dest_ip": getattr(data, "dest_ip", getattr(data, "destination_ip", None)),
                "source_port": getattr(data, "source_port", None),
                "destination_port": getattr(data, "destination_port", None),
                "protocol": getattr(data, "protocol", None),
                "process_name": getattr(data, "process_name", None),
                "process_id": getattr(data, "process_id", None),
                "parent_process": getattr(data, "parent_process", None),
                "command_line": getattr(data, "command_line", None),
                "file_hash": getattr(data, "file_hash", None),
                "file_path": getattr(data, "file_path", None),
                "domain": getattr(data, "domain", None),
                "url": getattr(data, "url", None),
                "action": getattr(data, "action", None),
                "status": getattr(data, "status", None),
                "raw_event": getattr(data, "raw_event", getattr(data, "raw_data", {})),
                "raw_data": getattr(data, "raw_data", getattr(data, "raw_event", {})),
                "metadata": getattr(data, "metadata_json", {}) or {},
                "trust_level": getattr(data, "trust_level", "UNTRUSTED"),
                "created_at": getattr(data, "created_at", datetime.now(timezone.utc)),
            }
        return data


class SecurityEventFilter(BaseModel):
    event_type: Optional[str] = None
    source: Optional[str] = None
    host: Optional[str] = None
    user: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    trust_level: Optional[TrustLevelEnum] = None
    severity: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    limit: int = Field(50, ge=1, le=1000)
    offset: int = Field(0, ge=0)


class IngestionMetricsResponse(BaseModel):
    total_ingested: int
    total_duplicates_skipped: int
    total_rejected: int
    by_source: Dict[str, int]
    by_event_type: Dict[str, int]
    by_trust_level: Dict[str, int]
    ingestion_rate_per_sec: float
    last_ingested_at: Optional[str] = None
