from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class IncidentQAQuery(BaseModel):
    question: str = Field(..., description="Grounded investigation question from the analyst")


class EvidenceCitation(BaseModel):
    type: str = Field(..., description="Evidence category: 'asset' | 'user' | 'alert' | 'technique' | 'event' | 'risk_factor' | 'incident'")
    id: str = Field(..., description="Identifier of the referenced artifact")
    description: str = Field(..., description="Concise summary of this evidence item")
    reference: str = Field(..., description="Database attribute or source reference path")
    confidence: Optional[float] = Field(default=1.0, description="Confidence score of this evidence item (0.0 - 1.0)")


class IncidentQAResponse(BaseModel):
    incident_id: str
    question: str
    answer: str
    grounded_evidence: List[EvidenceCitation] = Field(default_factory=list)
    sources_used: List[str] = Field(default_factory=list)
    confidence: float = Field(default=1.0)
    related_incident_ids: List[str] = Field(default_factory=list)
