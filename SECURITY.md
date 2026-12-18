# AEGIS — Security Architecture & Governance Specification

## 1. Security Philosophy & Principles

AEGIS operates under a **Zero-Trust Sovereign Security Posture**. The platform treats every external entity—including incoming telemetry, external threat intelligence feeds, analyst queries, and LLM-generated recommendations—as potentially compromised or adversarial.

### Core Security Principles:
1. **Least Privilege & Role-Based Access Control (RBAC)**: All REST endpoints and internal tools enforce strict role checks.
2. **Untrusted Telemetry Guarantee**: Incoming log streams are treated as passive data, never executable instructions.
3. **No Arbitrary Code/Command Execution**: Agents are architecturally blocked from spawning system shells (`exec`, `bash`, `powershell`, `cmd.exe`).
4. **No Arbitrary SQL Execution**: No agent has access to raw SQL execution primitives.
5. **Fail-Closed Policy Enforcement**: Any unverified action, invalid approval token, or unknown tool call results in immediate denial.
6. **Human-in-the-Loop for High-Impact Response**: The AI cannot unilaterally take destructive or service-impacting containment actions.
7. **Immutable Cryptographic Audit Logging**: Every agent step, tool call, policy verdict, and human decision is recorded.

---

## 2. Role-Based Access Control (RBAC) Matrix

| Endpoint / Capability | `SOC_ANALYST` | `SOC_MANAGER` | `SECURITY_ENGINEER` | `ADMIN` | `AUDITOR` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **View Dashboards & Events** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Triage & Update Alerts** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Trigger Agentic Investigation** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Grounded AI Q&A Investigation** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Propose Containment Actions** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Approve Low/Medium Actions** | ✅ | ✅ | ✅ | ✅ | ❌ |
| **Approve High-Impact Containment** | ❌ | ✅ | ❌ | ✅ | ❌ |
| **Override Crown Jewel Safety** | ❌ | ✅ (Dual) | ❌ | ✅ | ❌ |
| **Modify Autonomy Levels (0-3)** | ❌ | ✅ | ❌ | ✅ | ❌ |
| **Ingest Telemetry / Manage Rules** | ❌ | ❌ | ✅ | ✅ | ❌ |
| **Access Raw Audit Trail** | ❌ | ✅ | ❌ | ✅ | ✅ |
| **User & IAM Management** | ❌ | ❌ | ❌ | ✅ | ❌ |

---

## 3. Autonomy Governance Levels

AEGIS enforces four explicit operating autonomy modes configured by authorized SOC leadership:

```
[ LEVEL 0: OBSERVE ]
- Telemetry ingestion & detection run continuously.
- Response recommendations are disabled.
- System functions purely as a passive detection sensor.

[ LEVEL 1: RECOMMEND ]
- Full multi-agent investigation & attack correlation active.
- Response actions formulated as recommendations in incident reports.
- Execution is completely disabled (read-only advisory posture).

[ LEVEL 2: SUPERVISED (Default Baseline) ]
- Multi-agent investigation and risk assessment active.
- All response actions (low, medium, high) require explicit human sign-off.
- Single-use cryptographic nonce tokens enforce authorization.

[ LEVEL 3: CONTROLLED AUTONOMOUS ]
- Low-impact actions (forensic collection, tag indicators, enrich IOCs) auto-executed.
- High-impact actions (isolate endpoint, block IP, disable account) STILL require human sign-off.
- Protected target safety shields remain active and non-bypassable.
```

---

## 4. Kernel & Network Safety Shields

The `PolicyEngine` enforces hardcoded rules protecting mission-critical assets from accidental or adversary-induced disruption:

### Shielded Critical OS Binaries:
Termination of the following binaries is strictly prohibited by policy under all autonomy levels:
- `csrss.exe`
- `lsass.exe`
- `smss.exe`
- `winlogon.exe`
- `services.exe`
- `svchost.exe`
- `explorer.exe`
- `systemd` / `init`

### Shielded Infrastructure IPs:
Automated firewall drop or containment rules for the following IPs are strictly rejected:
- `127.0.0.1` / `::1` (Loopback)
- `0.0.0.0`
- `10.0.0.1` / `192.168.1.1` (Gateway infrastructure)
- `8.8.8.8` / `1.1.1.1` / `9.9.9.9` (Core recursive resolvers)

### Crown Jewel Infrastructure:
Endpoints containing identifiers such as `domain_controller`, `dc`, `vault`, `prod-db`, `pki`, or `ad-server` require dual-custody authorization signed off by an authorized `SOC_MANAGER`.

---

## 5. Anti-Replay Cryptographic Tokens

To prevent replay attacks and unauthorized execution:
1. When a high-impact response action is proposed, AEGIS generates a 256-bit cryptographically secure pseudorandom token:
   $$\text{Token} = \text{secrets.token\_urlsafe}(32)$$
2. The system stores the SHA-256 hash of the token with a 15-minute Time-To-Live (TTL).
3. The analyst must supply this token during the approval call:
   `POST /api/v1/response/actions/{id}/decision`
4. The system validates the hash, marks the token as spent, and invalidates it immediately to prevent replay.
