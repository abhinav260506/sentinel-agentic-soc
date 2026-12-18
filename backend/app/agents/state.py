from typing import TypedDict, List, Dict, Any, Optional


class InvestigationState(TypedDict):
    incident_id: int
    incident_uid: str
    incident_data: Dict[str, Any]
    evidence_pool: Dict[str, Any]
    known_evidence_ids: List[str]
    hypotheses: List[Dict[str, Any]]
    findings: List[Dict[str, Any]]
    threat_intel: Dict[str, Any]
    similar_past_incidents: List[Dict[str, Any]]
    institutional_memory_briefing: Optional[str]
    mitre_mapping: List[Dict[str, Any]]
    evidence_validation: Dict[str, Any]
    risk_assessment: Dict[str, Any]
    final_report: Dict[str, Any]
    trace: List[Dict[str, Any]]
    budget_usage: Dict[str, Any]
    current_step: str
    next_agent: str
    is_complete: bool
    error: Optional[str]
