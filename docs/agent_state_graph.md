# LangGraph Investigation State Machine

## 1. State Machine Topology

The investigation workflow is modeled as a cyclic state graph orchestrated by a central Supervisor node. Every specialist node processes its domain of evidence and returns state to the Supervisor for budget evaluation, loop checking, and dynamic branch selection.

```mermaid
stateDiagram-v2
    [*] --> Supervisor: Initial Incident State
    
    Supervisor --> InvestigationAgent: Route to Investigation
    InvestigationAgent --> Supervisor: Yield Hypotheses
    
    Supervisor --> CorrelationAgent: Route to Correlation
    CorrelationAgent --> Supervisor: Yield Blast Radius
    
    Supervisor --> ThreatIntelAgent: Route to Threat Intel
    ThreatIntelAgent --> Supervisor: Yield IOC Reputation
    
    Supervisor --> MitreAgent: Route to MITRE ATT&CK
    MitreAgent --> Supervisor: Yield Kill-Chain Mapping
    
    Supervisor --> EvidenceValidationAgent: Route to Evidence Validation
    EvidenceValidationAgent --> Supervisor: Yield Epistemic Grounding
    
    Supervisor --> RiskAgent: Route to Risk Agent
    RiskAgent --> Supervisor: Yield Impact & Priority
    
    Supervisor --> ReportingAgent: Route to Reporting Agent
    ReportingAgent --> Supervisor: Yield Final Dossier
    
    Supervisor --> [*]: Hand off to Human Analyst Review
    
    note right of Supervisor
        Budget Guard:
        Max 10 Iterations
        Max 16,000 Tokens
        Max 20 Tool Calls
        Max 60s Elapsed
    end note
```

---

## 2. Investigation State Schema

The central state object (`InvestigationState`) passed through the LangGraph graph is strictly typed:

```python
class InvestigationState(TypedDict):
    incident_id: int
    incident_data: Dict[str, Any]
    current_step: str
    next_agent: str
    
    # Forensic Artifacts
    hypotheses: List[Dict[str, Any]]
    findings: List[Dict[str, Any]]
    threat_intel: Dict[str, Any]
    mitre_mapping: List[Dict[str, Any]]
    evidence_validation: Dict[str, Any]
    risk_assessment: Dict[str, Any]
    final_report: Dict[str, Any]
    
    # Audit & Guards
    trace: List[Dict[str, Any]]
    budget_usage: Dict[str, Any]
    known_evidence_ids: List[str]
    is_complete: bool
    error: Optional[str]
```

---

## 3. Node Descriptions & State Transitions

| Node | Input Keys | Output Keys | Tools Invoked | Next Hop |
|---|---|---|---|---|
| **`supervisor`** | `budget_usage`, `current_step` | `next_agent`, `is_complete` | Internal budget check | Conditional edge via `route_supervisor` |
| **`investigation_agent`** | `incident_data`, `known_evidence_ids` | `hypotheses`, `current_step` | `query_security_events` | `supervisor` |
| **`correlation_agent`** | `incident_data`, `hypotheses` | `findings`, `current_step` | `query_incident_alerts` | `supervisor` |
| **`threat_intel_agent`** | `incident_data.indicators` | `threat_intel`, `current_step` | `lookup_indicator_intel` | `supervisor` |
| **`mitre_agent`** | `incident_data.techniques` | `mitre_mapping`, `current_step` | `lookup_mitre_technique` | `supervisor` |
| **`evidence_validation_agent`** | `findings`, `known_evidence_ids` | `evidence_validation`, `current_step` | `verify_evidence_grounding` | `supervisor` |
| **`risk_agent`** | `incident_data`, `evidence_validation` | `risk_assessment`, `current_step` | Internal quantitative scoring | `supervisor` |
| **`reporting_agent`** | All state artifacts | `final_report`, `current_step` | `generate_structured` | `supervisor` |

---

## 4. Failure Recovery and Convergence Guarantees

1. **Loop Prevention**:
   - Each traversal increments `budget_usage["iterations"]`.
   - If `iterations > 10`, the supervisor triggers a `BUDGET_GUARD_TRIGGERED` state, forces `next_agent = "reporting_agent"`, and concludes graph execution.
2. **Execution Timeout**:
   - The supervisor checks elapsed execution time on every invocation. If elapsed time exceeds 60 seconds, it triggers immediate convergence.
3. **Token Capping**:
   - Token expenditure is tracked across all node invocations. If `tokens_used > 16,000`, generation halts immediately.
4. **Anti-Hallucination Sentinel**:
   - If any claim marked `FACT` lacks a valid evidence ID matching `known_evidence_ids`, it is segregated into `ungrounded_claims` and reported in the dossier with an ungrounded claim warning badge.
