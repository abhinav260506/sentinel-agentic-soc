# Architecture Specification: Agentic AI for Autonomous Threat Detection

## 1. System Vision

The platform is an AI-native Security Operations Center (SOC) designed to solve the critical challenges of modern security operations: **alert overload**, **prolonged investigation time**, and **analyst cognitive fatigue**.

Rather than delegating high-volume raw telemetry detection to non-deterministic LLMs, the platform follows a hybrid neuro-symbolic architecture:
- **Rules, IOCs, and ML** perform deterministic, high-throughput detection.
- **Correlation Engines** link disparate telemetry events across time, hosts, and identities into cohesive Incidents.
- **Specialized AI Agents** autonomously conduct multi-step forensic investigations, enrich artifacts, query threat intelligence, map to MITRE ATT&CK, and calculate risk.
- **LLM Reasoning Layer** synthesizes evidence into coherent incident dossiers and explains severity.
- **Policy Engine & Human-in-the-Loop (HITL)** ensure critical remediation actions are audited and require human authorization.

---

## 2. Layered Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        SOC Analyst Web Interface                       │
│        (Next.js, TypeScript, Cyberpunk Dark SOC Command Center)        │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ HTTPS / REST / WebSockets
┌───────────────────────────────────▼────────────────────────────────────┐
│                             API Gateway                                │
│       (FastAPI, Rate Limiter, Correlation ID, Centralized Errors)      │
└───────────────────┬────────────────────────────────┬───────────────────┘
                    │                                │
┌───────────────────▼──────────────┐   ┌─────────────▼───────────────────┐
│     Authentication & RBAC        │   │       Audit Logging Service     │
│ (JWT, Passlib, 5 Security Roles) │   │  (Tamper-evident system trail)  │
└───────────────────┬──────────────┘   └─────────────┬───────────────────┘
                    │                                │
┌───────────────────▼────────────────────────────────▼───────────────────┐
│                          Service & Domain Layer                         │
│  ┌─────────────────────────┐  ┌──────────────────────────────────────┐ │
│  │ Event Ingestion Service │  │ Incident & Alert Management Service  │ │
│  └─────────────────────────┘  └──────────────────────────────────────┘ │
│  ┌───────────────────────────────────────────────────────────────────┐ │
│  │                     Extensible Provider Layer                     │ │
│  │  • LLM Providers: GeminiProvider | OllamaProvider                 │ │
│  │  • Threat Intel: LocalThreatIntel | VirusTotal | AlienVault OTX   │ │
│  │  • Response Actions: MockEDR | MockFirewall | MockIAM             │ │
│  └───────────────────────────────────────────────────────────────────┘ │
└───────────────────┬────────────────────────────────────────────────────┘
                    │
┌───────────────────▼────────────────────────────────────────────────────┐
│                        Repository & Data Access                        │
│            (SQLAlchemy 2.0 ORM, Alembic Migrations, Pydantic)          │
└───────────────────┬────────────────────────────────────────────────────┘
                    │
┌───────────────────▼────────────────────────────────────────────────────┐
│                          Persistence Layer                             │
│       PostgreSQL 16 + pgvector (with SQLite local fallback support)    │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Role-Based Access Control (RBAC) Matrix

The system enforces 5 distinct security personas across all API endpoints and UI features:

| Role | Description | Key Permissions |
|---|---|---|
| `SOC_ANALYST` | Front-line triage and incident investigations | View alerts, read/annotate incidents, search telemetry, execute read-only queries |
| `SOC_MANAGER` | Team leadership and governance | All Analyst permissions + assign incidents, approve response actions, review metrics |
| `SECURITY_ENGINEER`| Platform and detection engineering | Manage detection rules, configure log sources, ingest telemetry, configure pipelines |
| `ADMIN` | System and identity administration | User management, role assignments, system settings, database management |
| `AUDITOR` | Compliance and forensic oversight | Read-only access to all audit logs, incident histories, and system changes |

---

## 4. Phase-by-Phase Roadmap

1. **Phase 1 (Current)**: Architectural foundation, monorepo, FastAPI backend, Next.js frontend, PostgreSQL schema, JWT & RBAC, structured logging, rate limiting, and SOC dashboard shell.
2. **Phase 2**: Deterministic Detection Engine (Sigma rules, IOC matching, threshold heuristics).
3. **Phase 3**: Graph-based & Temporal Alert Correlation Engine (collapsing N alerts into 1 incident).
4. **Phase 4**: Multi-Agent Investigation Swarm (Investigation, Threat Intel, MITRE, Evidence, Risk, Reporting).
5. **Phase 5**: LLM Reasoning & Local Fallback (Google Gemini + Ollama providers with structured schemas).
6. **Phase 6**: MITRE ATT&CK Knowledge Integration (local STIX cache, technique mapping).
7. **Phase 7**: Evidence-backed Risk & Confidence Scoring Engine.
8. **Phase 8**: SOAR & Response Playbooks (Human-in-the-Loop containment workflows).
9. **Phase 9**: Synthetic Scenario Replayer (Brute force, credential dumping, lateral movement, C2).
10. **Phase 10**: End-to-end evaluation, benchmarking, and platform hardening.
