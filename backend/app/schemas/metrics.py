from typing import Dict, Any, Optional
from datetime import datetime
from pydantic import BaseModel, Field


class SOCMetricsResponse(BaseModel):
    """
    Enterprise SOC operational metrics computed dynamically from live database records.
    Zero hardcoded values.
    """
    total_alerts: int = Field(..., description="Total alerts recorded in system")
    new_alerts: int = Field(..., description="Alerts requiring initial triage (NEW or TRIAGING)")
    critical_alerts: int = Field(..., description="Alerts with CRITICAL severity")
    high_alerts: int = Field(..., description="Alerts with HIGH severity")
    open_incidents: int = Field(..., description="Incidents currently active (NEW, OPEN, INVESTIGATING)")
    
    false_positive_rate: float = Field(..., description="Ratio of false positive verdicts to total closed/evaluated items (0.0 - 1.0)")
    detection_rate: float = Field(..., description="True positive detection rate / recall across benchmark attack scenarios (0.0 - 1.0)")
    
    mttd_seconds: float = Field(..., description="Mean Time To Detect in seconds")
    mttd_formatted: str = Field(..., description="Human-readable MTTD (e.g. '2m 15s')")
    
    mttr_seconds: float = Field(..., description="Mean Time To Respond / Resolve in seconds")
    mttr_formatted: str = Field(..., description="Human-readable MTTR (e.g. '18m 40s')")
    
    mean_triage_time_seconds: float = Field(..., description="Mean Triage Time in seconds")
    mean_triage_time_formatted: str = Field(..., description="Human-readable Mean Triage Time (e.g. '1m 10s')")
    
    ai_assisted_triage_percentage: float = Field(..., description="Percentage of incidents/alerts triaged or investigated by AI agents (0.0 - 100.0)")
    
    severity_breakdown: Dict[str, int] = Field(default_factory=dict, description="Alert counts by severity")
    status_breakdown: Dict[str, int] = Field(default_factory=dict, description="Alert counts by status")
    source_breakdown: Dict[str, int] = Field(default_factory=dict, description="Alert counts by detection source")
    incident_severity_breakdown: Dict[str, int] = Field(default_factory=dict, description="Incident counts by severity")
    incident_status_breakdown: Dict[str, int] = Field(default_factory=dict, description="Incident counts by status")
    
    total_events: int = Field(default=0, description="Total ingested security events")
    timestamp: datetime = Field(..., description="UTC calculation timestamp")


class EvaluationBenchmarkResponse(BaseModel):
    """
    Ground-truth mathematical evaluation metrics across synthetic attack scenarios and benign enterprise baseline.
    """
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float
    false_negative_rate: float
    pr_auc: float
    total_evaluated_events: int
    malicious_scenarios_evaluated: int
    benign_baseline_events: int
    evaluated_at: datetime
