from datetime import datetime
from enum import Enum
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict


class EpistemicTypeEnum(str, Enum):
    FACT = "FACT"
    INFERENCE = "INFERENCE"
    HYPOTHESIS = "HYPOTHESIS"
    RECOMMENDATION = "RECOMMENDATION"


class AgentFinding(BaseModel):
    claim: str
    epistemic_type: EpistemicTypeEnum
    confidence: float = Field(0.9, ge=0.0, le=1.0)
    evidence_ids: List[str] = Field(default_factory=list)
    justification: str = ""


class HypothesisItem(BaseModel):
    id: str
    title: str
    theory: str
    confidence: float = Field(0.8, ge=0.0, le=1.0)
    status: str = Field("TESTING", description="TESTING, CONFIRMED, REFUTED")
    supporting_evidence_ids: List[str] = Field(default_factory=list)


class MitreTechniqueItem(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float = Field(0.9, ge=0.0, le=1.0)
    evidence_ids: List[str] = Field(default_factory=list)
    justification: str = ""


class InvestigationTraceItem(BaseModel):
    step_index: int
    agent: str
    state: str
    tool_used: Optional[str] = None
    input_summary: str
    output_summary: str
    model: str = "deterministic-agentic-v1"
    model_version: str = "1.0.0"
    prompt_version: str = "v1.2"
    execution_ms: float = 0.0
    success: bool = True
    error: Optional[str] = None
    timestamp: str


class BudgetUsage(BaseModel):
    tokens_used: int = 0
    tool_calls_count: int = 0
    iterations: int = 0
    max_tokens: int = 16000
    max_tool_calls: int = 20
    max_iterations: int = 10
    elapsed_seconds: float = 0.0


class InvestigationReport(BaseModel):
    title: str
    executive_summary: str
    root_cause: str
    attack_narrative: str
    recommended_actions: List[Dict[str, Any]] = Field(default_factory=list)
    confidence_score: float = 95.0
    analyst_review_status: str = "PENDING_APPROVAL"


class InvestigationBase(BaseModel):
    incident_id: int
    status: str = "RUNNING"
    hypotheses: List[Dict[str, Any]] = Field(default_factory=list)
    findings: List[Dict[str, Any]] = Field(default_factory=list)
    threat_intel: Dict[str, Any] = Field(default_factory=dict)
    mitre_mapping: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_validation: Dict[str, Any] = Field(default_factory=dict)
    risk_assessment: Dict[str, Any] = Field(default_factory=dict)
    final_report: Dict[str, Any] = Field(default_factory=dict)
    trace: List[Dict[str, Any]] = Field(default_factory=list)
    budget_usage: Dict[str, Any] = Field(default_factory=dict)


class InvestigationCreate(InvestigationBase):
    investigation_id: Optional[str] = None


class InvestigationRead(InvestigationBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: str
    created_at: datetime
    completed_at: Optional[datetime] = None
    execution_time_ms: float = 0.0
