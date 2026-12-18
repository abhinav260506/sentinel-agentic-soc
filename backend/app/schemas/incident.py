from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict, model_validator
from .user import UserRead


class IncidentStatusEnum(str, Enum):
    NEW = "NEW"
    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class IncidentSeverityEnum(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class IncidentPriorityEnum(str, Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class AnalystVerdictEnum(str, Enum):
    TRUE_POSITIVE = "TRUE_POSITIVE"
    BENIGN_POSITIVE = "BENIGN_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    UNDECIDED = "UNDECIDED"


class GraphNodeTypeEnum(str, Enum):
    User = "User"
    Host = "Host"
    IP = "IP"
    Domain = "Domain"
    Process = "Process"
    File = "File"
    Hash = "Hash"
    Alert = "Alert"
    Incident = "Incident"


class GraphEdgeRelationshipEnum(str, Enum):
    LOGGED_IN_FROM = "LOGGED_IN_FROM"
    EXECUTED = "EXECUTED"
    CONNECTED_TO = "CONNECTED_TO"
    RESOLVED_TO = "RESOLVED_TO"
    DOWNLOADED = "DOWNLOADED"
    CREATED = "CREATED"
    TRIGGERED = "TRIGGERED"
    RELATED_TO = "RELATED_TO"


class GraphNode(BaseModel):
    id: str
    label: str
    type: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    relationship: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class IncidentGraph(BaseModel):
    nodes: List[GraphNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)


class IncidentTimelineItem(BaseModel):
    timestamp: str
    stage: str
    title: str
    description: str
    severity: str
    entity: Optional[str] = None
    alert_id: Optional[str] = None
    mitre_technique: Optional[str] = None


class AnalystNote(BaseModel):
    id: str
    author: str
    text: str
    timestamp: str


class AnalystNoteCreate(BaseModel):
    text: str = Field(..., min_length=1, max_length=4000)


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatusEnum


class IncidentVerdictUpdate(BaseModel):
    verdict: AnalystVerdictEnum
    notes: Optional[str] = None


class IncidentBase(BaseModel):
    title: str = Field(..., max_length=255)
    summary: Optional[str] = Field(None, max_length=2000)
    investigation_summary: Optional[str] = Field(None, max_length=4000)
    severity: str = Field("HIGH", description="LOW, MEDIUM, HIGH, CRITICAL")
    priority: str = Field("P2", description="P1, P2, P3, P4")
    status: str = Field("OPEN", description="NEW, OPEN, INVESTIGATING, CONTAINED, RESOLVED, CLOSED, FALSE_POSITIVE")
    risk_score: float = Field(75.0, ge=0.0, le=100.0)
    confidence_score: float = Field(85.0, ge=0.0, le=100.0)
    assigned_to_id: Optional[int] = None

    affected_assets: List[str] = Field(default_factory=list)
    affected_users: List[str] = Field(default_factory=list)
    indicators: List[Dict[str, Any]] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    evidence: Dict[str, Any] = Field(default_factory=dict)

    attack_timeline: List[Dict[str, Any]] = Field(default_factory=list)
    attack_graph: Dict[str, Any] = Field(default_factory=dict)
    recommended_actions: List[Dict[str, Any]] = Field(default_factory=list)
    analyst_notes: List[Dict[str, Any]] = Field(default_factory=list)
    analyst_verdict: str = Field("UNDECIDED")

    # Backward compatibility
    mitre_tactics: List[str] = Field(default_factory=list)
    blast_radius: Dict[str, Any] = Field(default_factory=dict)
    timeline: List[Dict[str, Any]] = Field(default_factory=list)


class IncidentCreate(IncidentBase):
    incident_id: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    summary: Optional[str] = None
    investigation_summary: Optional[str] = None
    severity: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None
    risk_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    confidence_score: Optional[float] = Field(None, ge=0.0, le=100.0)
    assigned_to_id: Optional[int] = None
    affected_assets: Optional[List[str]] = None
    affected_users: Optional[List[str]] = None
    indicators: Optional[List[Dict[str, Any]]] = None
    techniques: Optional[List[str]] = None
    evidence: Optional[Dict[str, Any]] = None
    attack_timeline: Optional[List[Dict[str, Any]]] = None
    attack_graph: Optional[Dict[str, Any]] = None
    recommended_actions: Optional[List[Dict[str, Any]]] = None
    analyst_notes: Optional[List[Dict[str, Any]]] = None
    analyst_verdict: Optional[str] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    mitre_tactics: Optional[List[str]] = None
    blast_radius: Optional[Dict[str, Any]] = None
    timeline: Optional[List[Dict[str, Any]]] = None


class IncidentRead(IncidentBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    created_at: datetime
    updated_at: datetime
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    assignee: Optional[UserRead] = None


class IncidentFilter(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None
    priority: Optional[str] = None
    user: Optional[str] = None
    host: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    assigned_to_id: Optional[int] = None
    limit: int = 50
    skip: int = 0
