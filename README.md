![AEGIS Banner](docs/aegis-banner.svg)

# AEGIS

### Agentic Engine for Intelligent Security Investigation and Response

[![CI & AI Security Regression Pipeline](https://github.com/aegis-soc/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/aegis-soc/aegis/actions)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python: 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-green.svg)](https://fastapi.tiangolo.com/)
[![Next.js 14](https://img.shields.io/badge/Next.js-14.2+-black.svg)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.0+-blue.svg)](https://www.typescriptlang.org/)
[![Zero Fabrication](https://img.shields.io/badge/Evaluation-Reproducible%20Benchmarks-emerald.svg)](EVALUATION.md)

**AEGIS** is a professional-grade, analyst-facing Agentic AI Security Operations Center (SOC) platform. It unifies high-throughput telemetry ingestion, multi-layered deterministic and ML anomaly detection, automated graph correlation, autonomous multi-agent state-graph investigations (LangGraph), grounded threat intelligence RAG, deterministic risk scoring, and policy-governed human-in-the-loop response actions.

---

## 🎯 Primary Operational Objective

![AEGIS Architecture](docs/aegis-architecture.svg)

AEGIS replaces noisy alert queues and disjointed log searches with an autonomous, evidence-first investigation pipeline:

```
Security Telemetry (Syslog / EDR / DNS / IAM / Network / Cloud)
                          │
                          ▼
            [ Normalization & Trust Provenance ]
                          │
                          ▼
            [ Multi-Layer Detection Engine ]
            ├── Layer 1: Sigma-style Rules
            ├── Layer 2: Real-time IoC Matching
            ├── Layer 3: Temporal Behavioral Sequences
            └── Layer 4: ML Anomaly Detection (Isolation Forest & Supervised RF)
                          │
                          ▼
            [ Alert Management & Graph Correlation ]
            └── Entity linking: User, Host, IP, Domain, Hash, Temporal
                          │
                          ▼
            [ Agentic Investigation Orchestrator ]
            ├── Supervisor Agent (State graph, Budget Guard, Loop prevention)
            ├── Investigation Agent (Hypothesis formulation & queries)
            ├── Threat Intelligence Agent (RAG OSINT enrichment)
            ├── MITRE ATT&CK Agent (Tactic & technique mapping)
            ├── Correlation Agent (Blast radius & attack graph)
            ├── Evidence Validation Agent (FACT / INFERENCE / HYPOTHESIS separation)
            ├── Risk Assessment Agent (Mathematical factor weighting)
            └── Reporting Agent (Executive summary & containment)
                          │
                          ▼
            [ AI Security Gateway & Policy Engine ]
            ├── 10-Stage Zero-Trust Gateway (Anti-injection, token stripping)
            ├── Safety Shields (Kernel OS binaries & Network IP immunity)
            └── Autonomy Levels (0: Observe, 1: Recommend, 2: Supervised, 3: Autonomous)
                          │
                          ▼
            [ Human-In-The-Loop SOC Console ]
            └── Analyst Reviews Evidence → Approves Action (Single-use Nonce Token)
```

---

## 🌟 Core Pillars & Key Features

### 1. Evidence-First Reasoning (No Hallucinations)
The LLM is never the sole source of truth. Every finding explicitly differentiates:
- **`FACT`**: Observable telemetry events with verified event IDs (`EVT-10291`).
- **`INFERENCE`**: Behavioral deduplication and blast radius deductions.
- **`HYPOTHESIS`**: Competing intrusion theories subjected to testing.
- **`RECOMMENDATION`**: Actionable response options governed by security policies.

### 2. AI Security Gateway (10-Stage Defense)
Treats the AI agent runtime itself as an attack surface:
- Invariant: **Agents can NEVER execute arbitrary shell commands** (`exec`, `bash`, `powershell`).
- Invariant: **Agents can NEVER execute raw SQL queries** (Strictly typed ORM parameter binding).
- Blocks Direct & Indirect Prompt Injection, Malicious logs, Usernames, Filenames, DNS records, RAG poisoning, and Secret leaks.

### 3. Controlled Autonomy & Safety Shields
- **Level 0 (Observe)**: Telemetry analytics only; responses disabled.
- **Level 1 (Recommend)**: AI formulates containment recommendations; execution inhibited.
- **Level 2 (Supervised - Default)**: Mandatory dual-custody human sign-off with single-use cryptographic tokens (`token_hash`).
- **Level 3 (Controlled Autonomous)**: Low-impact actions auto-executed; high-impact actions strictly require human approval.
- **Protected Targets**: Core OS binaries (`csrss.exe`, `lsass.exe`) and critical infrastructure IPs (`127.0.0.1`, DNS) are shielded from termination or firewall drops.

### 4. Non-Fabricated Empirical Benchmarks
Calculated from reproducible experiments over 10 synthetic attack scenarios and 18 benign enterprise baselines:
- **Mean Triage Time (MTT)**: 480.0s (Baseline) ➔ **35.0s (Agentic)** — **13.7x speedup**
- **Analyst Investigation Time**: 1800.0s ➔ **120.0s** — **15.0x speedup**
- **MTTD / MTTR**: 97.9% and 95.0% reductions respectively.
- **Hallucination Rate**: 18.0% (Baseline) ➔ **0.0% (Agentic Grounding Check)**.

---

## 🚀 Quick Start (One Command Startup)

### Running with Docker Compose (Recommended)
```bash
git clone https://github.com/aegis-soc/aegis.git
cd aegis
docker compose up --build
```

- **AEGIS SOC Web Console**: `http://localhost:3000`
- **FastAPI Interactive Swagger Docs**: `http://localhost:8000/docs`
- **Demo Mode**: Operates 100% locally with zero external paid API keys required.

### Default Analyst Credentials
| Username | Password | Role | Description |
| :--- | :--- | :--- | :--- |
| `analyst` | `analyst123` | `SOC_ANALYST` | Triage, search, propose actions |
| `manager` | `manager123` | `SOC_MANAGER` | Dual-custody approvals, policy change |
| `engineer` | `engineer123` | `SECURITY_ENGINEER` | Rule management, ingest pipelines |
| `admin` | `admin123` | `ADMIN` | Full administrative control |
| `auditor` | `auditor123` | `AUDITOR` | Read-only cryptographic audit logs |

---

## 📚 Master Documentation Index

| Document | Purpose |
| :--- | :--- |
| [**ARCHITECTURE.md**](ARCHITECTURE.md) | High-level system architecture, data flows, and component interactions |
| [**SECURITY.md**](SECURITY.md) | Security principles, RBAC model, safety shields, and zero-trust controls |
| [**THREAT_MODEL.md**](THREAT_MODEL.md) | Formal STRIDE/AI threat model, attack vectors, mitigations, and residual risks |
| [**API.md**](API.md) | Comprehensive REST API documentation and payload schemas |
| [**AGENTS.md**](AGENTS.md) | Multi-agent state graph, LangGraph supervisor, and specialized nodes |
| [**DETECTION_ENGINE.md**](DETECTION_ENGINE.md) | 4-layer detection architecture: Rules, IoCs, Behaviors, and ML |
| [**ML.md**](ML.md) | Machine learning model cards (Isolation Forest & Supervised Random Forest) |
| [**RAG.md**](RAG.md) | Knowledge retrieval architecture, vector stores, and RAG poisoning defenses |
| [**EVALUATION.md**](EVALUATION.md) | Empirical evaluation methodology, 18-vector adversarial testing, and SOC benchmarks |
| [**DEPLOYMENT.md**](DEPLOYMENT.md) | Docker Compose, Kubernetes manifests, air-gapped setup, and production tuning |
| [**CONTRIBUTING.md**](CONTRIBUTING.md) | Engineering standards, testing requirements, and pull request guidelines |

---

## 🧪 Testing & Verification

Run automated unit, integration, and security regression tests:

```bash
# In backend/
cd backend
python -m pytest tests/test_phase*.py -v

# Run Live 18-Vector Adversarial Benchmark & SOC Comparison
python tests/verify_phase9_live.py
```

Run frontend typechecking:
```bash
cd frontend
npm run typecheck # or npx tsc --noEmit
```

---

## 🛡️ License & Disclaimer

AEGIS is open-source software licensed under the **Apache License 2.0**.
*Notice: Built for defensive cybersecurity operations and research. Do not use for unauthorized or malicious testing.*
