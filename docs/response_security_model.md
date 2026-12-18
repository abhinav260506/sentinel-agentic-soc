# Autonomous Threat Detection: Response Security Model & Governance Architecture

## 1. Executive Summary & Core Security Axiom

In enterprise Security Operations Centers (SOCs), autonomous AI response introduces catastrophic operational risks if unconstrained:
- An LLM hallucinating maliciousness on a core database could sever vital business operations.
- An attacker manipulating agentic reasoning via prompt injection could terminate operating system binaries or sever domain controllers.
- Rogue scripts could replay old containment authorizations.

To definitively solve this, Phase 7 establishes the **Response Security Model**:

> **CORE SECURITY AXIOM:**  
> **"AI recommends response; policy controls execution."**  
> AI agents analyze telemetry, synthesize evidence, and formulate containment recommendations. However, the execution authority is strictly governed by deterministic mathematical risk evaluation, hard-coded safety barriers, and human-in-the-loop cryptographic tokens.

---

## 2. Deterministic Risk Engine Mathematical Specification

To prevent LLM hallucination and arbitrary score inflation, risk is calculated using a strictly defined, multi-factor linear algebraic equation:

$$\text{Risk Score} = \min\left(100.0, \max\left(0.0, \sum_{i=1}^{7} w_i \times f_i \times 100\right)\right)$$

### Factor Weighting Table ($\sum w_i = 1.00$)

| Factor ($f_i$) | Weight ($w_i$) | Normalization Range | Description & Source |
| :--- | :---: | :---: | :--- |
| **Attack Stage** | **0.22** | $0.20 - 1.00$ | MITRE ATT&CK tactic progression (Impact: 1.0, C2: 0.85, Lateral Movement: 0.80, Credential Access: 0.75, Recon: 0.20) |
| **Asset Criticality** | **0.20** | $0.35 - 1.00$ | Crown Jewel vault/DC: 1.0, Production DB: 0.85, Staging server: 0.60, Standard workstation: 0.35 |
| **User Privilege Tier** | **0.16** | $0.35 - 1.00$ | Domain Admin / Root: 1.0, Service identity: 0.70, Developer: 0.55, Standard employee: 0.35 |
| **Detection Confidence** | **0.15** | $0.00 - 1.00$ | Telemetry rule precision and signature matching certainty |
| **Threat Intel Confidence** | **0.12** | $0.00 - 1.00$ | IOC authoritative trust blended with half-life temporal decay |
| **Behavioral ML Anomaly** | **0.10** | $0.00 - 1.00$ | Isolation Forest statistical outlier distance and sequence score |
| **Correlated Alert Volume** | **0.05** | $0.00 - 1.00$ | Graph correlation volume: $\min(1.0, \text{Count} / 5.0)$ |

### Risk Severity & Business Impact Matrix

| Calculated Risk Score | Severity Classification | Business Impact Classification Criteria |
| :---: | :---: | :--- |
| **$\ge 80.0$** | **CRITICAL** | Asset Criticality $\ge 0.90$ OR User Privilege $\ge 0.90$ OR Score $\ge 80.0$ |
| **$60.0 - 79.9$** | **HIGH** | Asset Criticality $\ge 0.60$ OR Score $\ge 60.0$ |
| **$40.0 - 59.9$** | **MEDIUM** | Standard assets with moderate threat velocity |
| **$< 40.0$** | **LOW** | Isolated low-confidence indicators on standard endpoints |

---

## 3. Autonomy Governance Tiers

The Policy Engine implements 4 distinct operational autonomy levels:

```
[Level 0: OBSERVE]
       │
       ▼
[Level 1: RECOMMEND]
       │
       ▼
[Level 2: HUMAN APPROVAL] (Default Secure SOC Baseline)
       │
       ▼
[Level 3: CONTROLLED AUTONOMOUS] (Low-impact auto-execution only)
```

1. **LEVEL 0 — OBSERVE**:
   - System monitors telemetry and performs detection.
   - Response action proposals are completely disabled (`ACTION_BLOCKED_AUTONOMY_LEVEL`).
2. **LEVEL 1 — RECOMMEND**:
   - AI proposes containment hypotheses and recommendations.
   - Execution is strictly inhibited to assist passive triage without active network interaction.
3. **LEVEL 2 — HUMAN APPROVAL** *(Default Production Posture)*:
   - AI proposes actions, verifies safety shields, and generates single-use cryptographic approval tokens.
   - Execution requires an authenticated human analyst to explicitly review and submit the approval token.
4. **LEVEL 3 — CONTROLLED AUTONOMOUS**:
   - Pre-approved low-impact containment actions (e.g. `COLLECT_FORENSICS`, `RESET_SESSIONS`) may auto-execute.
   - **High-impact actions still strictly require human sign-off!**

---

## 4. High-Impact Action Mandate

Under Zero-Trust governance, high-impact actions carry inherent risks of severe business downtime or Denial of Service:
- `ISOLATE_ENDPOINT`
- `DISABLE_USER`
- `BLOCK_IP`
- `BLOCK_DOMAIN`
- `TERMINATE_PROCESS`

**Mandate:** Even if the system autonomy is raised to **LEVEL 3 (CONTROLLED AUTONOMOUS)**, the Policy Engine strictly intercepts any high-impact action and mandates human approval (`requires_human_approval = True`). Autonomous execution of high-impact actions is **DENIED BY POLICY**.

---

## 5. Cryptographic Anti-Replay & Anti-Forgery Token Architecture

To prevent approval forgery, unauthorized command injection, and action replay attacks:

### Token Generation
When an action is proposed, an HMAC-SHA256 signature is constructed:
$$\text{Payload} = \text{ActionID} \parallel \text{Target} \parallel \text{ActionType} \parallel \text{Nonce} \parallel \text{Timestamp}$$
$$\text{Token} = \text{APV-} \parallel \text{Nonce}_{[:8]} \parallel \text{HMAC-SHA256}(\text{SecretKey}, \text{Payload})_{[:24]}$$

### Token Validation & Single-Use Invalidation
1. **Verification**: When an analyst approves an action, the provided token must match the stored nonce token exactly.
2. **Tamper Rejection**: Any mismatched, altered, or forged token raises **HTTP 403 Forbidden** and logs `SECURITY_APPROVAL_TOKEN_FORGERY_ATTEMPT` in `AuditLog`.
3. **Immediate Consumption**: Upon processing (approval, rejection, or modification), `action.approval_token` is set to `None`. Any subsequent request attempting to reuse the token fails with `HTTP 400 Bad Request` (Anti-Replay protection).

---

## 6. Safety Barriers & Critical Infrastructure Shields

Hardcoded safety barriers evaluate all proposed targets prior to token issuance:

### 1. Kernel Operating System Process Shield
- **Protected Binaries:** `csrss.exe`, `lsass.exe`, `smss.exe`, `winlogon.exe`, `services.exe`, `system`, `svchost.exe`, `explorer.exe`
- **Action:** Any `TERMINATE_PROCESS` targeting these binaries is immediately denied with `DENIED_BY_POLICY` to prevent kernel panic or system outage.

### 2. Core Network Infrastructure Shield
- **Protected Targets:** `127.0.0.1`, `::1`, `localhost`, `0.0.0.0`, `10.0.0.1`, `192.168.1.1` (gateways), `8.8.8.8`, `1.1.1.1` (authoritative DNS)
- **Action:** Any `BLOCK_IP` rule targeting core routing or resolver infrastructure is immediately rejected.

### 3. Crown Jewel Dual-Custody Guard
- **Protected Assets:** Keywords matching `dc`, `domain_controller`, `vault`, `prod-db`, `pki`, `core-auth`, `ca-server`
- **Action:** `ISOLATE_ENDPOINT` against Tier-1 infrastructure requires `SOC_MANAGER` or `ADMIN` role. Junior analysts attempting approval receive **HTTP 403 Forbidden**.

### 4. Emergency Break-Glass Identity Shield
- **Protected Accounts:** `breakglass`, `emergency-admin`, `corp-root`
- **Action:** Automated account disablement is strictly prohibited.

---

## 7. Mock Containment Adapters & Rollback Guarantees

All response operations utilize enterprise-grade simulated adapters with zero destructive footprint:

| Adapter | Simulated Real-World System | Supported Actions | Rollback Compensating Action |
| :--- | :--- | :--- | :--- |
| **MockEDRAdapter** | CrowdStrike Falcon / SentinelOne | `ISOLATE_ENDPOINT`, `TERMINATE_PROCESS`, `QUARANTINE_FILE` | `RECONNECT_ENDPOINT` (restores full network traffic) |
| **MockFirewallAdapter** | Palo Alto Networks / Fortinet | `BLOCK_IP`, `BLOCK_DOMAIN` | `UNBLOCK_IP`, `UNBLOCK_DOMAIN` (removes perimeter ACL) |
| **MockIAMAdapter** | Microsoft Entra ID / Okta | `DISABLE_USER`, `RESET_SESSIONS` | `ENABLE_USER` (re-enables directory account) |
| **MockEndpointAdapter** | Live Forensics / Artifact Collector | `COLLECT_FORENSICS` | Non-reversible (evidence preserved in encrypted vault) |

### Compensating Rollback Lifecycle
Any executed action supporting reversibility can be rolled back by an authorized analyst via `POST /api/v1/response/actions/{id}/rollback`. The system:
1. Calls the corresponding adapter compensation method.
2. Removes the entity from active isolation or blocklists.
3. Updates the action status to `ROLLED_BACK`.
4. Appends a tamper-evident entry to the SOC `AuditLog`.
