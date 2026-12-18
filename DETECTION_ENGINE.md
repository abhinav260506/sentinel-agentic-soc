# AEGIS — Multi-Layer Detection Engine Specification

The AEGIS Detection Engine operates across four distinct defense layers, evaluating normalized security telemetry to generate high-fidelity, confidence-calibrated alerts.

```
                   Normalized Security Event Stream
                                  │
                                  ├────────────────────────┐
                                  ▼                        ▼
                        [ Layer 1: Rules ]        [ Layer 2: IOCs ]
                        - Sigma-style logic       - IPv4 / FQDN / Hash
                        - Regex & Entropy         - Threat Intel DB
                                  │                        │
                                  ├────────────────────────┘
                                  │ (Triggered Alerts)
                                  ▼
                     [ Layer 3: Behavioral ]
                     - Sliding State Machine
                     - Attack Progression
                                  │
                                  ▼
                     [ Layer 4: Machine Learning ]
                     - Unsupervised Isolation Forest
                     - Supervised Random Forest Classifier
                                  │
                                  ▼
                       Correlated Alert Output
```

---

## 1. Layer 1 — Deterministic Sigma-Style Rules

Implements deterministic inspection over process, network, and authentication telemetry:

| Rule ID | Rule Name | MITRE Technique | Description |
| :--- | :--- | :---: | :--- |
| `RULE-AUTH-001` | Distributed Brute Force | `T1110.001` | $\ge 5$ consecutive failed logons within a 3-minute sliding window |
| `RULE-PROC-001` | Obfuscated PowerShell Execution | `T1059.001` | PowerShell spawned with `-enc`, hidden window style, or high entropy |
| `RULE-CRED-001` | LSASS Memory Dumping | `T1003.001` | Access to `lsass.exe` memory via `procdump`, `mimikatz`, or `comsvcs.dll` |
| `RULE-NET-001`  | C2 Beaconing Pattern | `T1071.001` | Outbound TLS connection to untrusted foreign IP with periodic jitter |
| `RULE-PRIV-001` | Token Impersonation / SeDebug | `T1134.001` | Elevation to `NT AUTHORITY\SYSTEM` via token manipulation |
| `RULE-PERS-001` | Registry Run Key Persistence | `T1547.001` | Modification to `CurrentVersion\Run` or Scheduled Task registration |

---

## 2. Layer 2 — IOC Matching Engine

- Performs $O(1)$ in-memory lookups against active indicators of compromise:
  - **IPv4 / IPv6 Addresses**: High-risk threat actor infrastructure.
  - **Domains / FQDNs**: Dynamic DNS and known C2 controllers.
  - **SHA-256 Hashes**: Known malware families and secondary stage payloads.
- Enriched with confidence metrics and attribution tags from the threat intelligence database.

---

## 3. Layer 3 — Behavioral Detection State Machine

Detects complex multi-step kill chains that bypass static threshold alerts:

```mermaid
stateDiagram-v2
    [*] --> InitialAuthFailures
    InitialAuthFailures --> SuspiciousLogonSuccess : Valid Credentials Sprayed
    SuspiciousLogonSuccess --> EncodedExecution : Obfuscated Shell Spawned
    EncodedExecution --> CredentialDumping : LSASS Injection Attempt
    CredentialDumping --> OutboundC2 : External Beacon Established
    OutboundC2 --> AlertTriggered : High-Severity Multi-Stage Alert
```

---

## 4. Layer 4 — Machine Learning Anomaly Detection

### 4.1 Unsupervised Isolation Forest (`IsolationForestAnomalyDetector`)
- Detects zero-day anomalies by modeling multi-dimensional benign telemetry distributions.
- **Features Extracted**:
  1. `event_frequency`: Event burst density.
  2. `failed_auth_ratio`: Ratio of authentication failures.
  3. `unique_dest_ports`: Network fan-out degree.
  4. `off_hours_flag`: Activity outside standard business hours.
  5. `command_entropy`: Shannon entropy of command-line arguments.
  6. `external_ip_flag`: Non-RFC 1918 destination IP indicator.
  7. `high_severity_ratio`: Density of upstream warning flags.
- **Output**: Calibrated anomaly score $[0.0, 1.0]$ and confidence rating.

### 4.2 Supervised Random Forest Classifier (`SupervisedThreatClassifier`)
- Trained on ground-truth labeled attack telemetry scenarios and baseline enterprise telemetry.
- Provides probabilistic classification distinguishing benign administrative operations from malicious intrusions.
