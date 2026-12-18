# AEGIS — System Architecture Specification

## 1. High-Level Architecture Overview

AEGIS (Agentic Engine for Intelligent Security Investigation and Response) is built as a multi-layer sovereign cybersecurity platform combining stream/batch event processing, multi-layer threat detection, graph-based alert correlation, state-machine agentic investigation, and controlled policy response.

```
                              ┌────────────────────────────────────────┐
                              │  Security Telemetry Sources (External) │
                              │  - Windows Security Logs (EventID)     │
                              │  - CrowdStrike / SentinelOne EDR       │
                              │  - Core DNS Query Logs                 │
                              │  - Palo Alto / Fortinet Firewall       │
                              │  - AWS CloudTrail / Azure Activity     │
                              └───────────────────┬────────────────────┘
                                                  │ (JSON / NDJSON / Syslog)
                                                  ▼
                              ┌────────────────────────────────────────┐
                              │     Data Ingestion & Normalization     │
                              │  - Schema Validation (Pydantic v2)     │
                              │  - ECS / OCSF Normalized Event Model   │
                              │  - Deduplication & Trust Flagging      │
                              └───────────────────┬────────────────────┘
                                                  │
                                                  ▼
                              ┌────────────────────────────────────────┐
                              │       Multi-Layer Detection Engine     │
                              │  ├── Layer 1: Sigma Deterministic Rules│
                              │  ├── Layer 2: Threat Intel IOC Matching│
                              │  ├── Layer 3: Behavioral State Machine │
                              │  └── Layer 4: ML Anomaly & Supervised  │
                              └───────────────────┬────────────────────┘
                                                  │ (Generated Alerts)
                                                  ▼
                              ┌────────────────────────────────────────┐
                              │       Alert Correlation Engine         │
                              │  - Entity Graph Builder (User/Host/IP) │
                              │  - Temporal Clustering Window (15 min) │
                              │  - Blast Radius Deduplication          │
                              └───────────────────┬────────────────────┘
                                                  │ (Correlated Incidents)
                                                  ▼
                              ┌────────────────────────────────────────┐
                              │     Agentic Investigation Enclave      │
                              │  - LangGraph State Machine Supervisor  │
                              │  - Specialized Investigation Nodes     │
                              │  - Evidence Validation & Grounding     │
                              │  - MITRE ATT&CK Alignment              │
                              └───────────────────┬────────────────────┘
                                                  │
                                                  ▼
                              ┌────────────────────────────────────────┐
                              │    AI Security Gateway & Policy Engine │
                              │  - 10-Stage Injection Defense & Scrubber│
                              │  - Zero Shell / Zero SQL Enforcement   │
                              │  - Autonomy Levels (0 to 3)            │
                              │  - Kernel Process & Network Shields    │
                              └───────────────────┬────────────────────┘
                                                  │ (Governed Recommendations)
                                                  ▼
                              ┌────────────────────────────────────────┐
                              │       Human-In-The-Loop SOC Console    │
                              │  - Real-time Next.js / React Console   │
                              │  - Attack Graph Canvas & Timeline      │
                              │  - Single-Use Nonce Token Approvals    │
                              │  - Mock Adapters (EDR, FW, IAM)        │
                              └────────────────────────────────────────┘
```

---

## 2. Core Subsystems

### 2.1 Ingestion & Normalization Layer
- **Endpoints**: `POST /api/v1/events`, `POST /api/v1/events/bulk`.
- **Supported Formats**: JSON arrays, NDJSON line streams, single raw payloads.
- **Normalization Engine**: Implements the ECS/OCSF unified schema mapping event types:
  `authentication`, `process`, `network`, `dns`, `cloud_api`.
- **Deduplication**: SHA-256 fingerprinting on `(source, host, timestamp, event_type, command_line/query)`.

### 2.2 4-Layer Detection Engine
- **Layer 1 (Deterministic)**: Rule evaluations targeting brute-force attempts, encoded PowerShell cradles, LSASS credential dumping, and administrative token abuse.
- **Layer 2 (IOC Matching)**: Exact matching against known malicious IPv4, FQDNs, URLs, and SHA-256 binary hashes.
- **Layer 3 (Behavioral Sequences)**: Sliding stateful window tracking multi-step attacker progressions: `Auth Failure ➔ Auth Success ➔ Process Spawn ➔ Outbound C2`.
- **Layer 4 (Machine Learning)**:
  - Unsupervised: Scikit-learn **Isolation Forest** computing multi-dimensional anomaly scores over event burst frequencies, entropy, and off-hours indicators.
  - Supervised: **Random Forest Threat Classifier** estimating malicious attack probability.

### 2.3 Graph-Based Alert Correlation
- Prevents alert fatigue by merging isolated alerts into unified multi-stage **Incidents**.
- Graph nodes represent assets, users, processes, files, and domains. Edges capture relationships (`LOGGED_IN_FROM`, `EXECUTED`, `RESOLVED_TO`, `CONNECTED_TO`).
- Evaluates temporal proximity (default 15-minute sliding window) and shared entity footprints.

### 2.4 Autonomous Multi-Agent Investigation (LangGraph)
- **Supervisor Agent**: Central orchestrator tracking budget constraints (`MAX_ITERATIONS = 10`, `MAX_TOKENS = 16,000`, `MAX_EXECUTION_TIME = 60s`).
- **Investigation Agent**: Formulates initial forensic hypotheses based on telemetry entities.
- **Threat Intel Agent**: Queries verified knowledge base and external feeds for indicator reputation.
- **MITRE ATT&CK Agent**: Identifies kill-chain phases and maps behavior to Enterprise ATT&CK matrix techniques.
- **Evidence Validation Agent**: Enforces strict grounding. Segregates conclusions into `FACT`, `INFERENCE`, `HYPOTHESIS`, and flags ungrounded assertions.
- **Risk Assessment Agent**: Computes deterministic risk scores based on weighted factors:
  $$\text{Risk} = w_{\text{crit}} \cdot \text{Criticality} + w_{\text{conf}} \cdot \text{Confidence} + w_{\text{intel}} \cdot \text{Intel} + w_{\text{beh}} \cdot \text{Behavior} + w_{\text{stage}} \cdot \text{Stage}$$
- **Reporting Agent**: Compiles executive briefing, root cause analysis, and containment options.

### 2.5 AI Security Gateway & Tool Sandbox
- **10-Stage Pipeline**: Inspects all incoming telemetry, prompts, and threat intel before LLM processing.
- **Invariants**: Shell execution is strictly prohibited. Raw SQL query execution is strictly prohibited.
- **Output Validation**: Redacts credentials (JWTs, API keys, passwords) and checks for hallucinated evidence IDs.

### 2.6 Policy Engine & Controlled Response
- **Governance**: Autonomy Levels 0 (Observe) through 3 (Controlled Autonomous).
- **Safety Barriers**: Hardcoded protection preventing automated termination of protected operating system binaries (`csrss.exe`, `lsass.exe`, `winlogon.exe`) or blocking internal gateway/loopback IPs.
- **Dual-Custody Approvals**: Actions impacting Crown Jewel targets require elevated `SOC_MANAGER` or `ADMIN` sign-off.
- **Execution**: Simulated mock adapters for EDR (host isolation), Firewall (IP drop), and IAM (account lock).

---

## 3. Data Flow Architecture

```mermaid
sequenceDiagram
    autonumber
    participant Source as Telemetry Generator
    participant Ingest as Ingestion Service
    participant Detect as Multi-Layer Detection
    participant Correlate as Alert Correlation
    participant Graph as LangGraph Multi-Agent
    participant Gateway as AI Security Gateway
    participant Policy as Policy Engine
    participant Analyst as SOC Analyst Console

    Source->>Ingest: POST /api/v1/events/bulk
    Ingest->>Detect: Normalized Security Events
    Detect->>Correlate: Triggered Alerts (Rules + ML)
    Correlate->>Graph: Multi-Stage Incident
    Graph->>Gateway: Telemetry Context + Hypotheses
    Gateway->>Gateway: Scan Injections & Sanitize
    Gateway->>Graph: Grounded Context Envelope
    Graph->>Graph: Validate Evidence & Calculate Risk
    Graph->>Policy: Propose Containment Actions
    Policy->>Analyst: Queued Action with Single-Use Nonce
    Analyst->>Policy: POST /api/v1/response/actions/{id}/decision (APPROVE)
    Policy->>Policy: Verify Nonce & Execute via Mock Adapter
    Policy-->>Analyst: Audit Record & Telemetry Verified
```
