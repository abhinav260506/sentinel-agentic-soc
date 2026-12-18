# Correlation Architecture & Incident Construction Engine

## 1. Executive Summary

Phase 4 implements the **Alert Correlation & Incident Construction Engine** for the "Agentic AI for Autonomous Threat Detection" platform.

In modern Security Operations Centers, alert overload paralyzes analysts. Instead of forcing analysts to review dozens of disconnected alerts:
```
Alert 1 (Brute Force Auth)
Alert 2 (Obfuscated PowerShell)
Alert 3 (Cobalt Strike C2 Beacon)
Alert 4 (LSASS Memory Dump)
```
The correlation engine deterministically connects the dots to synthesize a single coherent **Incident**:
```
             INCIDENT: Credential Compromise & C2 Beaconing
                                  |
         ┌────────────────────────┼────────────────────────┐
         ↓                        ↓                        ↓
       Alert                    Alert                    Alert
         |                        |                        |
        Host                     User                      IP
  (WKSTN-01)                   (alice)              (198.51.100.42)
```

---

## 2. Zero-LLM Correlation Guarantee

> [!IMPORTANT]
> **Deterministic Reliability & Zero Cost**
> The correlation engine is **100% deterministic**. It does not rely on LLM prompts or probabilistic natural language calls for primary grouping.
> 
> - **Speed**: Sub-millisecond pairwise entity evaluation and graph clustering.
> - **Cost**: $0.00 API token expense.
> - **Reproducibility**: Identical telemetry sequences produce mathematically identical incident clusters every time.

---

## 3. Multi-Factor Correlation Model

Pairwise alert correlation between Alert $A_i$ and Alert $A_j$ is evaluated across six deterministic dimensions:

### 1. Mathematical Scoring Formula

$$S(A_i, A_j) = \min\left(1.0, \left(\sum_{k} w_k \cdot f_k(A_i, A_j) + \beta_{\text{synergy}}\right) \times T(\Delta t)\right)$$

Where:
- $w_k$: Weight assigned to entity overlap factor $k$.
- $f_k \in \{0, 1\}$: Binary indicator whether alerts share entity $k$.
- $\beta_{\text{synergy}}$: Bonus for complementary MITRE kill-chain tactics.
- $T(\Delta t)$: Temporal proximity decay function.

### 2. Entity Overlap Weights

| Factor | Weight ($w_k$) | Description |
|---|---|---|
| **Shared Host** | $0.35$ | Both alerts target or originate from the same endpoint (e.g. `WKSTN-01`). |
| **Shared User** | $0.35$ | Both alerts involve the same user identity (e.g. `alice`). |
| **Shared External IP** | $0.40$ | Both alerts communicate with the same public adversary IP (non-RFC1918). |
| **Shared Malicious Domain** | $0.40$ | Identical C2 domain resolution or HTTP egress request. |
| **Shared File Hash** | $0.40$ | Identical SHA-256 or MD5 malware payload hash. |
| **Shared Internal IP** | $0.20$ | Shared private subnet IP address (e.g. `10.0.1.10`). |
| **Shared Process** | $0.20$ | Identical binary name (e.g. `powershell.exe`, `mimikatz.exe`). |

### 3. Kill-Chain Progression Synergy ($\beta_{\text{synergy}} = 0.15$)

If two alerts share at least one entity (user, host, or IP) and represent progression across distinct MITRE ATT&CK kill-chain tactics:
$$\text{Initial Access} \longrightarrow \text{Execution} \longrightarrow \text{Credential Access} \longrightarrow \text{Lateral Movement} \longrightarrow \text{Impact / Exfiltration}$$
A synergy bonus of $+0.15$ is added to the correlation score.

### 4. Temporal Proximity Decay Function ($T(\Delta t)$)

Let $\Delta t = |t_{A_i} - t_{A_j}|$ in seconds, with sliding correlation window $W = 3600\,\text{s}$ (1 hour):

$$T(\Delta t) = \begin{cases} 
1.0 & \text{if } \Delta t \le W \\
\max\left(0.2, 1.0 - 0.8 \times \frac{\Delta t - W}{W}\right) & \text{if } W < \Delta t \le 2W \\
0.0 & \text{if } \Delta t > 2W \quad (\text{unless identical file hash or C2 domain})
\end{cases}$$

Alerts occurring more than 2 hours apart with no shared high-fidelity IOC (hash/domain) have $T(\Delta t) = 0$, guaranteeing that historical or unrelated alerts are never merged.

---

## 4. Graph Clustering & Incident Synthesis

```mermaid
graph LR
    subgraph Cluster 1: Incident #001
        A1[Alert 1: Brute Force] ---|S=0.85| A2[Alert 2: Encoded PS]
        A2 ---|S=0.85| A3[Alert 3: LSASS Dump]
        A1 ---|S=0.75| A4[Alert 4: C2 Beacon]
    end

    subgraph Cluster 2: Incident #002
        A5[Alert 5: Finance Chmod]
    end

    subgraph Cluster 3: Incident #003
        A6[Alert 6: Eng DGA Query]
    end
```

### 1. Connected-Component Clustering

1. **Threshold Filtering**: An undirected edge exists between $A_i$ and $A_j$ if:
   $$S(A_i, A_j) \ge 0.40$$
2. **Graph Traversal**: Connected components are discovered using Breadth-First Search (BFS).
3. **Isolation Guarantee**: Unrelated alerts with no shared entities or separated by wide temporal gaps form disconnected subgraphs, producing separate, cleanly isolated incidents.

### 2. Risk Score Derivation

$$\text{Risk} = \min\left(100.0, \text{Base}(\text{Max Severity}) + \min(15.0, (k - 1) \times 4.0) + \min(15.0, |\text{Techniques}| \times 3.0)\right)$$

- $\text{Base}(\text{CRITICAL}) = 85.0$, $\text{Base}(\text{HIGH}) = 70.0$, $\text{Base}(\text{MEDIUM}) = 50.0$, $\text{Base}(\text{LOW}) = 30.0$.
- Multi-alert escalation: each additional correlated alert adds $+4.0$ risk.
- Kill-chain diversity: each unique MITRE technique adds $+3.0$ risk.

### 3. Priority Mapping

| Risk Score Range | Priority Tier | SLA / Handling Policy |
|---|---|---|
| **$\ge 80.0$** | **P1 (Critical)** | Immediate automated containment recommendation; < 15 min response |
| **$60.0 - 79.9$** | **P2 (High)** | Active investigation; < 1 hour response |
| **$40.0 - 59.9$** | **P3 (Medium)** | Standard queue; analyst review within 4 hours |
| **$< 40.0$** | **P4 (Low)** | Informational or low-risk anomaly; batch triage |

### 4. Confidence Score

$$\text{Confidence} = \min\left(100.0, \frac{1}{k}\sum_{i=1}^{k} \text{conf}(A_i) + \text{EntityBonus}\right)$$

Where $\text{EntityBonus} = +5.0$ when both targeted host and compromised user are confirmed.

---

## 5. Lifecycle State Machine

Incidents traverse 7 strict lifecycle states:

```mermaid
stateDiagram-v2
    [*] --> NEW: Auto-Synthesized
    NEW --> OPEN: Ingestion Acknowledged
    OPEN --> INVESTIGATING: Assigned / Agent Active
    INVESTIGATING --> CONTAINED: Host Isolated / Token Revoked
    CONTAINED --> RESOLVED: Threat Remediated
    RESOLVED --> CLOSED: Post-Incident Review
    OPEN --> FALSE_POSITIVE: Analyst Overrode Verdict
    INVESTIGATING --> FALSE_POSITIVE: Benign Positive Closed
    FALSE_POSITIVE --> CLOSED
    CLOSED --> [*]
```
