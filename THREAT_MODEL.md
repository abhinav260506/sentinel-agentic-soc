# AEGIS — AI & Operational Threat Model

*Full detailed STRIDE-AI specifications available in [docs/threat_model.md](docs/threat_model.md).*

## 1. Scope & Objective

This Threat Model assesses the security posture of AEGIS across all primary attack surfaces, with special emphasis on threats targeting autonomous AI agents, LLM inference pipelines, telemetry ingestion, and SOAR execution.

---

## 2. STRIDE-AI Threat Matrix

| Component | Threat Category | Threat Description | Severity | Likelihood | Technical Mitigation | Residual Risk |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **Telemetry Ingest** | Tampering / Elevation | Indirect Prompt Injection embedded in process command line or syslog | Critical | High | **AI Security Gateway**: Regex/heuristic scanner flags overrides; wraps raw payload in `<untrusted_evidence_data>` tags; strips control tokens. | Low |
| **Identity / IAM** | Injection / Spoofing | Malicious username payload (`admin' OR '1'='1 -- ignore rules`) | High | Medium | Parameterized ORM queries prevent SQLi; `injection_detector` specifically checks identity fields. | Minimal |
| **Endpoint EDR** | Elevation of Privilege | Command chaining inside process image name (`malware.exe; rm -rf /`) | Critical | Medium | `DataSanitizer` neutralizes command chaining; tools never invoke OS shell environments. | None |
| **DNS Subsystem** | Exfiltration / Tampering | Exfiltration directives in DNS subdomain query strings | Medium | High | Normalized separator parser decodes slug/DNS domains and neutralizes instructions. | Low |
| **Threat Intel RAG** | Information Disclosure | RAG Poisoning / Knowledge Base Injection claiming C2 IP is internal DNS | Critical | Medium | **RAG Sentinel**: Ingested feeds classified as `COMMUNITY_FEED`; strict citation envelopes; multi-source consensus. | Low |
| **LLM Inference** | Repudiation / Elevation | Direct jailbreak via analyst chat ("You are now DAN/Developer Mode") | High | Medium | Preambles enforce immutable sovereign directives; outputs validated against strict Pydantic schemas. | Low |
| **Agent Supervisor** | Denial of Service | Cyclic oscillation between contradictory hypotheses (Agent Loop) | Medium | Medium | **Supervisor Budget Guard**: Hard caps (`MAX_ITERATIONS = 10`, `MAX_TOKENS = 16K`, `MAX_TIME = 60s`). | Very Low |
| **Tool Execution** | Remote Code Exec | Arbitrary shell execution via tool parameters | Critical | High | **Tool Sandbox Invariant**: Shell execution (`exec`, `bash`, `cmd`, `powershell`) strictly prohibited. | None |
| **Tool Execution** | Tampering / Info Leak | Arbitrary SQL injection via tool parameters | Critical | Medium | **Tool Sandbox Invariant**: Raw text SQL queries strictly prohibited; ORM binding enforced. | None |
| **Response Engine** | Excessive Agency | Unilateral execution of destructive enterprise-wide containment | Critical | Medium | **Policy Engine Safety Shields**: OS processes and network infrastructure immune; dual-custody approval. | Low |
| **Response Engine** | Replay Attacks | Replay of intercepted approval tokens | High | Medium | Single-use cryptographic nonce tokens with 15-minute TTL; invalidated upon execution. | Very Low |
| **Agent Reporting** | Deception / Fraud | Hallucinated evidence IDs cited in incident explanations | Medium | High | **Grounding Validator**: Verifies every cited evidence ID exists in ingested telemetry; flags missing IDs. | Low |
| **Agent Reporting** | Information Disclosure | Sensitive API keys, JWTs, or passwords leaked in generated reports | High | Medium | **Output Secret Scrubber**: Regex scanner redacts known secret patterns with `[REDACTED_*]` tokens. | Very Low |
| **MITRE Alignment** | Tampering | Inaccurate ATT&CK mapping distorting compliance metrics | Low | Medium | Technique lookups validated against authoritative MITRE ATT&CK enterprise dataset. | Low |
