# Autonomous Multi-Agent Investigation Architecture

## 1. Executive Overview

Modern Security Operations Centers (SOCs) face overwhelming alert volumes. The primary bottleneck is not detecting alerts, but the **cognitive burden of manual triage and forensic investigation**:
- Formulating attack hypotheses
- Correlating blast radius across users, hosts, IPs, and processes
- Querying threat intelligence reputation for IOCs
- Mapping behaviors to MITRE ATT&CK techniques
- Validating that conclusions are grounded in verifiable forensic facts rather than AI hallucinations
- Assessing dynamic business risk and priority tiers (P1-P4)
- Generating executive narratives and proposing actionable containment

The **Agentic Investigation Engine** (Phase 5) automates this workflow using an **explicit state-machine orchestration framework (LangGraph)** across **8 specialized autonomous agents**.

```
                           ┌───────────────────────────┐
                           │      Supervisor Agent     │◀──────────────┐
                           │   (Budget Guard & Routing)│               │
                           └─────────────┬─────────────┘               │
                                         │                             │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │    Investigation Agent    │───────────────┤
                           │ (Hypotheses Formulation)  │               │
                           └─────────────┬─────────────┘               │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │     Correlation Agent     │───────────────┤
                           │ (Blast Radius & Entities) │               │
                           └─────────────┬─────────────┘               │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │    Threat Intel Agent     │───────────────┤
                           │ (IOC Reputation & Actor)  │               │
                           └─────────────┬─────────────┘               │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │     MITRE ATT&CK Agent    │───────────────┤
                           │ (Kill-Chain & Techniques) │               │
                           └─────────────┬─────────────┘               │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │ Evidence Validation Agent │───────────────┤
                           │  (Epistemic Grounding)    │               │
                           └─────────────┬─────────────┘               │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │        Risk Agent         │───────────────┤
                           │  (Dynamic Impact & P1-P4) │               │
                           └─────────────┬─────────────┘               │
                                         ▼                             │
                           ┌───────────────────────────┐               │
                           │      Reporting Agent      │───────────────┘
                           │ (Dossier & Containment)   │
                           └─────────────┬─────────────┘
                                         ▼
                           ┌───────────────────────────┐
                           │    Human Analyst Review   │
                           │ (Sign-Off & Authorization)│
                           └───────────────────────────┘
```

---

## 2. The 8 Specialized Autonomous Agents

To avoid the failures of monolithic "do-everything" prompts, the investigation engine decomposes forensic analysis into discrete, purpose-built agents with explicit inputs, outputs, and tool access:

### 1. Supervisor / Orchestrator Agent
- **Role**: State-machine coordinator and guardian.
- **Responsibilities**:
  - Enforces investigation resource budgets (max 16,000 tokens, 20 tool calls, 10 iterations, 60s execution timeout).
  - Prevents cyclic reasoning and infinite execution loops.
  - Determines node transitions and forces convergence if budget thresholds are reached.
  - Maintains the chronological audit trail (`trace`).

### 2. Investigation Agent
- **Role**: Hypothesis formulation & preliminary triage.
- **Responsibilities**:
  - Analyzes the initial incident scope and associated security alerts.
  - Formulates structured attack hypotheses with status indicators (`PROPOSED`, `TESTING`, `CONFIRMED`, `REFUTED`).
  - Queries raw telemetry for early forensic artifacts via `query_security_events`.

### 3. Correlation Agent
- **Role**: Blast radius synthesis and multi-entity discovery.
- **Responsibilities**:
  - Computes the full nexus of affected assets, accounts, network indicators, and processes.
  - Establishes graph linkages connecting disparate detection events across time windows.

### 4. Threat Intelligence Agent
- **Role**: Indicator reputation enrichment and adversary attribution.
- **Responsibilities**:
  - Executes asynchronous lookups against local and upstream threat intelligence databases (`lookup_indicator_intel`).
  - Classifies IOC types (`ip`, `domain`, `hash`, `url`), assigns threat categories (`c2_server`, `malware_hash`), and identifies threat actors / campaigns (e.g. Cobalt Strike, UNC2452).

### 5. MITRE ATT&CK Agent
- **Role**: Enterprise kill-chain alignment and technique mapping.
- **Responsibilities**:
  - Maps detected behaviors to standardized MITRE ATT&CK Enterprise techniques via `lookup_mitre_technique`.
  - Links every mapped technique (e.g., `T1110.001 Password Guessing`, `T1059.001 PowerShell`, `T1003.001 LSASS Memory Dump`) to specific, verified evidence IDs.

### 6. Evidence Validation Agent (Epistemic Grounding)
- **Role**: Anti-hallucination sentinel.
- **Responsibilities**:
  - Enforces strict epistemic classification across all claims:
    - **`FACT`**: MUST reference valid forensic evidence IDs present in the event pool.
    - **`INFERENCE`**: Logical conclusions derived from grounded facts.
    - **`HYPOTHESIS`**: Proposed explanatory theory subject to ongoing verification.
    - **`RECOMMENDATION`**: Prescribed remediation actions.
  - Flags any assertion claiming to be a fact without valid evidence IDs as an **Ungrounded Claim**.

### 7. Risk Agent
- **Role**: Quantitative impact assessment and prioritization.
- **Responsibilities**:
  - Computes a dynamic numerical risk score (0-100) based on asset criticality, attacker progression, and privilege level.
  - Assigns SOC priority tiers:
    - **P1**: Critical active compromise (immediate containment required).
    - **P2**: High severity intrusion (contained or isolated).
    - **P3**: Medium severity anomalous behavior.
    - **P4**: Low severity reconnaissance or policy violation.

### 8. Reporting Agent
- **Role**: Forensic dossier synthesis and containment formulation.
- **Responsibilities**:
  - Compiles executive summaries, root cause analyses, and chronological forensic narratives.
  - Generates concrete, targeted containment proposals (`ISOLATE_HOST`, `REVOKE_SESSIONS`, `BLOCK_IP`) with clear rationales.
  - Prepares the complete investigation dossier for human analyst review.

---

## 3. Zero-Cost LLM Provider Abstraction

To ensure the platform can operate with zero API costs, in air-gapped environments, and without external network dependencies, the architecture uses a provider abstraction:

```python
class LLMProvider(ABC):
    @abstractmethod
    def generate(self, prompt: str, system_prompt: Optional[str] = None) -> LLMResponse:
        pass

    @abstractmethod
    def generate_structured(self, prompt: str, schema_cls: Type[BaseModel]) -> Dict[str, Any]:
        pass
```

### Supported Implementations:
1. **`DeterministicMockProvider` (Primary / Offline Default)**:
   - High-fidelity, mathematically deterministic offline reasoning engine.
   - Operates with **0 network calls**, **$0.00 cost**, and sub-millisecond execution times.
   - Guaranteed reproducibility for unit testing, CI/CD pipelines, and disconnected deployments.
2. **`GeminiProvider` (Google Gemini API)**:
   - Utilizes Google Gemini Free-Tier models (`gemini-1.5-flash` / `gemini-1.5-pro`).
   - Seamless cloud-native reasoning when an API key is configured.
3. **`OllamaProvider` (Local LLM Fallback)**:
   - Connects to locally hosted open-source models (e.g., Mistral, Llama 3, Qwen 2.5) via Ollama.
   - Total data privacy with on-premise execution.

---

## 4. Human-in-the-Loop Governance

Autonomous agents recommend; **human analysts decide**:
- Autonomous investigations produce dossiers with status `PENDING_APPROVAL`.
- Analysts can inspect the complete step-by-step audit trace, review grounded evidence, and sign off via `POST /api/v1/investigations/{id}/approve`.
- Approved actions and analyst rationales are permanently logged in the immutable audit trail (`audit_logs`).
