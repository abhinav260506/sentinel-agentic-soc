# AEGIS — Multi-Agent Architecture & Specialized Agents

AEGIS coordinates autonomous security investigations through a directed state-graph powered by **LangGraph**. Investigations execute within a deterministic state machine supervised by a central controller that enforces computational budgets, prevents agent loops, and governs tool dispatch.

---

## 1. Multi-Agent State Graph

```mermaid
stateDiagram-v2
    [*] --> Supervisor
    Supervisor --> InvestigationAgent : Stage 1 (Initial Hypotheses)
    InvestigationAgent --> Supervisor : Telemetry Query Results
    Supervisor --> CorrelationAgent : Stage 2 (Blast Radius & Attack Graph)
    CorrelationAgent --> Supervisor : Correlated Entities
    Supervisor --> ThreatIntelAgent : Stage 3 (IOC Enrichment via RAG)
    ThreatIntelAgent --> Supervisor : Enriched Indicators
    Supervisor --> MitreAgent : Stage 4 (TTP Kill-Chain Mapping)
    MitreAgent --> Supervisor : Mapped Techniques
    Supervisor --> EvidenceValidationAgent : Stage 5 (Grounding Verification)
    EvidenceValidationAgent --> Supervisor : Validated Claims
    Supervisor --> RiskAgent : Stage 6 (Mathematical Risk Scoring)
    RiskAgent --> Supervisor : Prioritized Score & Impact
    Supervisor --> ReportingAgent : Stage 7 (Executive Synthesis)
    ReportingAgent --> Supervisor : Final Incident Dossier
    Supervisor --> [*] : Complete / Human Review
```

---

## 2. Specialized Security Agents

### 2.1 Supervisor Agent (`supervisor.py`)
- **Mission**: Acts as the central investigation conductor and budget enforcer.
- **Loop Guards & Budget Caps**:
  - `MAX_ITERATIONS = 10`
  - `MAX_TOKENS = 16,000`
  - `MAX_EXECUTION_TIME_SECONDS = 60.0`
- If limits are reached, the supervisor forces immediate convergence to the `reporting_agent` with partial findings, ensuring no runaway compute costs or infinite loops.

### 2.2 Investigation Agent (`investigation.py`)
- **Mission**: Formulates competing intrusion hypotheses and gathers initial forensic telemetry.
- **Behavior**: Uses the `query_security_events` tool to pull relevant process executions, network connections, and logon events.

### 2.3 Threat Intelligence Agent (`threat_intel.py`)
- **Mission**: Enriches extracted observable indicators (IPs, domains, hashes) against authoritative and community knowledge stores.
- **Rule of Truth**: Never hallucinates threat reputations. If an IOC is not in the knowledge base, it explicitly returns: `"No verified intelligence found."`

### 2.4 Correlation Agent (`correlation.py`)
- **Mission**: Analyzes entity linkage across affected hosts, users, and networks to reconstruct the attack timeline and calculate the overall blast radius.

### 2.5 MITRE ATT&CK Agent (`mitre_attck.py`)
- **Mission**: Maps observed behaviors to the MITRE ATT&CK Enterprise Matrix.
- **Validation**: Requires supporting evidence IDs for every mapped technique; unsupported claims are discarded.

### 2.6 Evidence Validation Agent (`evidence_validation.py`)
- **Mission**: Scrutinizes all statements from prior agents to verify factual grounding.
- **Epistemic Classification**:
  - `FACT`: Direct observable telemetry confirmed by event IDs.
  - `INFERENCE`: Probabilistic deductions based on correlated facts.
  - `HYPOTHESIS`: Working assumptions requiring further verification.
  - `RECOMMENDATION`: Suggested response playbooks.

### 2.7 Risk Assessment Agent (`risk_agent.py`)
- **Mission**: Calculates deterministic composite risk scores using mathematical factor weights.
- The LLM does not arbitrarily assign risk numbers; scores are determined by formula.

### 2.8 Reporting Agent (`reporting.py`)
- **Mission**: Synthesizes the finalized incident dossier into an executive briefing, attack narrative, and recommended response actions.

---

## 3. Controlled Agent Tool Registry

Agents interact with the system strictly through a sandboxed tool registry (`ToolSandbox`):
1. `query_security_events`: Parameterized retrieval of security events.
2. `query_incident_alerts`: Correlation alert inspection.
3. `lookup_indicator_intel`: IOC threat intelligence queries.
4. `lookup_mitre_technique`: MITRE technique specification retrieval.
5. `verify_evidence_grounding`: Evidence cross-checking.

**Non-Negotiable Invariants**:
- Zero shell execution capability.
- Zero raw SQL execution capability.
- Every tool call requires caller role verification and leaves an immutable audit trace.
