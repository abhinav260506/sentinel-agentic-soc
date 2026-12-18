# Detection Architecture: Multi-Layer Threat Detection Engine

## 1. Architectural Philosophy: Neuro-Symbolic & Zero LLM Dependency

A foundational design requirement of the **Agentic AI for Autonomous Threat Detection** platform is that **the detection engine must remain completely independent from Large Language Models (LLMs)**.

Modern security operations cannot tolerate the latency, non-determinism, hallucinations, or token expenses of querying LLMs to evaluate high-velocity telemetry streams. If external LLM APIs (e.g. Gemini) or local LLM runtimes (e.g. Ollama) are completely unreachable or offline, the threat detection engine must continue operating with **100% throughput, zero degradation, and deterministic fidelity**.

```
                           Raw Ingested Security Events (JSON / NDJSON)
                                                │
                                                ▼
                         ┌──────────────────────────────────────────────┐
                         │      Layer 1: Deterministic Rule Engine      │
                         │    (Brute Force, PowerShell, LSASS, Priv)    │
                         └──────────────────────┬───────────────────────┘
                                                │
                                                ▼
                         ┌──────────────────────────────────────────────┐
                         │       Layer 2: IOC Threat Intel Matcher      │
                         │      (IP, Domain, URL, File Hash Feeds)      │
                         └──────────────────────┬───────────────────────┘
                                                │
                                                ▼
                         ┌──────────────────────────────────────────────┐
                         │   Layer 3: Behavioral Sequence Correlator    │
                         │     (Failed Auth -> Logon -> Proc -> C2)     │
                         └──────────────────────┬───────────────────────┘
                                                │
                                                ▼
                         ┌──────────────────────────────────────────────┐
                         │  Layer 4: ML Anomaly Detector (Iso Forest)   │
                         │     (Feature Vectors, Outlier Score, Conf)   │
                         └──────────────────────┬───────────────────────┘
                                                │
                                                ▼
                         ┌──────────────────────────────────────────────┐
                         │         Detection Engine Coordinator         │
                         │    (Deduplication Window, Alert Factory)     │
                         └──────────────────────┬───────────────────────┘
                                                │
                                                ▼
                                   Standardized Alert Stream
```

---

## 2. The Four Detection Layers

### Layer 1 — Deterministic Rule-Based Detection
- **Execution Mechanism**: Compiled regex patterns, string semantics, entropy calculations, and temporal window checks.
- **Latency**: Sub-millisecond per event.
- **Coverage**:
  - `RULE_BRUTE_FORCE`: Threshold-based failed logon attempts (>= 3 failures per user/IP within 10m).
  - `RULE_SUSPICIOUS_POWERSHELL`: Script execution with download cradles (`Net.WebClient`, `DownloadString`, `IEX`, `-w hidden`, `-nop`).
  - `RULE_ENCODED_POWERSHELL`: Obfuscated Base64 CLI arguments (`-enc`, `-encodedcommand`).
  - `RULE_CREDENTIAL_DUMPING`: Mimikatz, Sekurlsa, ProcDump against `lsass.exe`, memory access masks (`0x1010`, `0x1438`).
  - `RULE_SUSPICIOUS_PROCESS_EXEC`: Volume Shadow Copy deletion (`vssadmin delete shadows`), boot recovery invalidation (`bcdedit`).
  - `RULE_PRIVILEGE_ESCALATION`: Windows Event ID 4672 with sensitive privileges (`SeDebugPrivilege`) and AWS IAM policy escalation (`AdministratorAccess`).
  - `RULE_SUSPICIOUS_DNS`: DGA domain patterns with high Shannon entropy (> 3.8) and length > 20 chars.
  - `RULE_LATERAL_MOVEMENT`: PsExec remote service installations (`PSEXESVC`, Event ID 7045) and remote WMI process spawns.
  - `RULE_IMPOSSIBLE_TRAVEL`: Geographically infeasible successive authentications from distinct public IP subnets within 15 minutes.

---

### Layer 2 — IOC Threat Intelligence Matching
- **Execution Mechanism**: In-memory hashtables indexed across 4 indicator types:
  - **IP Addresses**: Ingress/egress IPv4 and IPv6 addresses.
  - **Domains**: FQDNs, DNS query targets, host headers.
  - **URLs**: Full payload staging endpoints and download URIs.
  - **File Hashes**: SHA-256 and MD5 execution hashes.
- **Metadata Enriched**:
  - Indicator string
  - Indicator type (`ip`, `domain`, `url`, `file_hash`)
  - Threat classification (`c2_controller`, `brute_force_botnet`, `credential_stealer`, `ransomware_encryptor`, `web_shell`)
  - Source threat feed (e.g. `AbuseCH_ThreatFox`, `EmergingThreats`, `AlienVault_OTX`)
  - Confidence rating (0–100%)
  - Tags and first/last seen timestamps

---

### Layer 3 — Behavioral Sequence Correlation
- **Execution Mechanism**: Stateful temporal sliding-window state machines tracked per entity (`user:<username>`, `host:<hostname>`, `ip:<source_ip>`).
- **Monitored Sequences**:
  1. **Multi-Stage Compromise Chain**:
     $$\text{Failed Auth} \longrightarrow \text{Successful Auth} \longrightarrow \text{Suspicious Process} \longrightarrow \text{Outbound C2 Egress}$$
     Spanning up to 30 minutes. Correlates disparate event types into a unified critical incident.
  2. **Ransomware Precursor Sequence**:
     $$\text{Process Spawn} \longrightarrow \text{Volume Shadow Copy Invalidation} \longrightarrow \text{C2 Rendezvous / Encryption Burst}$$
  3. **Data Staging & Exfiltration Sequence**:
     $$\text{Off-Hours File Read} \longrightarrow \text{Archive Compression} \longrightarrow \text{Massive Outbound HTTPS Transfer (> 5MB)}$$

---

### Layer 4 — Machine Learning Anomaly Detection
- **Algorithm**: Scikit-Learn `IsolationForest` unsupervised outlier ensemble ($n=100$, contamination=0.08).
- **Features Extracted per Entity**:
  1. `event_frequency`: Volume of events in sliding window.
  2. `failed_auth_ratio`: Proportion of failed authentications.
  3. `unique_dest_ports`: Port diversity metric.
  4. `off_hours_flag`: Binary indicator (night 20:00–06:00 UTC or weekend).
  5. `command_entropy`: Shannon entropy of command lines.
  6. `external_ip_flag`: Non-RFC1918 egress destination.
  7. `high_severity_ratio`: Density of high/critical telemetry.
- **Safety Guardrail**:
  - Anomaly detection outputs an outlier score and flag without autonomous accusation of malice.
  - Generated alerts are tagged as `[MEDIUM] Statistical Anomaly Detected` and source `ml_anomaly`, requiring analyst review or correlation before escalating.

---

## 3. Alert Model & Lifecycle Management

Every generated alert is persisted in SQLite/PostgreSQL with the following schema:
- `alert_id`: Unique UUIDv4 identifier.
- `timestamp`: UTC timestamp of trigger event.
- `title`: Standardized summary prefixed by severity.
- `description`: Detailed technical explanation of the detection.
- `severity`: `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- `confidence`: Calibrated integer score (0–100).
- `source`: Layer origin (`deterministic_rule`, `ioc_match`, `behavioral_sequence`, `ml_anomaly`).
- `detection_rule`: Identifier of the rule or IOC matched.
- `entities`: Extracted entities (`users`, `hosts`, `ips`, `processes`).
- `evidence`: Full forensic payload, sequence steps, matched telemetry event IDs, or ML feature vector.
- `ml_score`: Continuous anomaly score (if generated by ML).
- `model_version`: Model version string.
- `status`: Formal SOC lifecycle state:
  $$\text{NEW} \longrightarrow \text{TRIAGING} \longrightarrow \text{INVESTIGATING} \longrightarrow \text{ESCALATED} \longrightarrow \begin{cases} \text{CONFIRMED} \longrightarrow \text{RESOLVED} \longrightarrow \text{CLOSED} \\ \text{FALSE\_POSITIVE} \longrightarrow \text{CLOSED} \end{cases}$$

---

## 4. Deduplication & Storm Protection

To prevent alert storms when an entity performs repetitive actions (e.g. repeated PowerShell executions in a script loop):
- The `DetectionCoordinator` maintains a 5-minute deduplication window per `(detection_rule, entity_id)`.
- If an alert with the same rule and entity was created in the last 5 minutes, additional alerts are suppressed while recording the evidence into existing incident context.
