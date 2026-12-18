from typing import Optional, Dict, Any, List
from datetime import datetime
from pydantic import BaseModel, Field


class AnalystFeedbackCreate(BaseModel):
    target_type: str = Field(..., description="Target entity type: ALERT, INCIDENT, or RULE")
    target_id: str = Field(..., description="Target identifier (alert_id, incident_id, or rule_id)")
    feedback_type: str = Field(
        ...,
        description="Type of feedback: FALSE_POSITIVE, TRUE_POSITIVE, BENIGN_POSITIVE, RISK_SCORE_ADJUSTMENT, or TECHNIQUE_CORRECTION",
    )
    original_value: Optional[str] = Field(None, description="Original value prior to override")
    adjusted_value: str = Field(..., description="Analyst adjusted value / verdict")
    rule_id: Optional[str] = Field(None, description="Optional associated rule ID for direct confidence tuning")
    notes: Optional[str] = Field(None, description="Analyst rationale and justification notes")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Arbitrary forensic context metadata")


class AnalystFeedbackRead(BaseModel):
    id: int
    feedback_id: str
    created_at: datetime
    analyst_username: str
    target_type: str
    target_id: str
    rule_id: Optional[str] = None
    feedback_type: str
    original_value: Optional[str] = None
    adjusted_value: str
    confidence_delta: float
    notes: Optional[str] = None
    metadata_json: Dict[str, Any] = Field(default_factory=dict)

    class Config:
        from_attributes = True


class SimilarIncidentMatch(BaseModel):
    incident_id: str
    title: str
    similarity: float
    similarity_pct: int
    root_cause: str
    mitre_techniques: List[str]
    successful_mitigation: str
    analyst_notes: Optional[str] = ""
    affected_assets: List[str] = Field(default_factory=list)
    severity: str
    resolution_date: str


class InstitutionalMemoryQueryResponse(BaseModel):
    query_title: str
    precedent_briefing: str
    total_matches: int
    matches: List[SimilarIncidentMatch]
