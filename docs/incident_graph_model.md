# Incident Entity Graph & Attack Timeline Model

## 1. Graph Model Overview

The **Entity & Attack Graph** transforms unstructured telemetry into a connected knowledge graph representing the topology, execution paths, and identity footprints of an adversary intrusion.

```mermaid
graph TD
    Inc[Incident: INC-2026-00101]
    
    U[User: alice]
    H[Host: WKSTN-01]
    IP_Attacker[IP: 203.0.113.15]
    IP_C2[IP: 198.51.100.42]
    Dom[Domain: malicious-c2-beacon.com]
    Proc_PS[Process: powershell.exe]
    Proc_MK[Process: mimikatz.exe]
    Al_Brute[Alert: Brute Force Succeeded]
    Al_C2[Alert: C2 Beaconing]

    U -->|LOGGED_IN_FROM| H
    U -->|LOGGED_IN_FROM| IP_Attacker
    U -->|EXECUTED| Proc_PS
    H -->|EXECUTED| Proc_MK
    Dom -->|RESOLVED_TO| IP_C2
    Proc_PS -->|CONNECTED_TO| IP_C2
    H -->|TRIGGERED| Al_Brute
    Proc_PS -->|TRIGGERED| Al_C2
    Al_Brute -->|RELATED_TO| Inc
    Al_C2 -->|RELATED_TO| Inc
```

---

## 2. Graph Node Taxonomy

| Node Type | Prefix ID Format | Example Identifier | Properties Dictionary |
|---|---|---|---|
| **Incident** | `incident:{incident_id}` | `incident:INC-2026-00101` | `title`, `severity`, `priority`, `risk_score` |
| **Alert** | `alert:{alert_id}` | `alert:alt-scen1-003` | `severity`, `rule`, `confidence` |
| **User** | `user:{username}` | `user:alice` | `username`, `department`, `privilege_level` |
| **Host** | `host:{hostname}` | `host:WKSTN-01.corp.internal` | `hostname`, `os`, `criticality` |
| **IP** | `ip:{ipv4_address}` | `ip:198.51.100.42` | `ip`, `is_internal`, `is_external`, `geo_country` |
| **Domain** | `domain:{domain_name}` | `domain:malicious-c2-beacon.com` | `domain`, `tld`, `entropy` |
| **Process** | `process:{process_name}` | `process:mimikatz.exe` | `process_name`, `command_line`, `pid` |
| **File** | `file:{file_path}` | `file:C:\Windows\Temp\beacon.dll` | `file_path`, `size_bytes`, `extension` |
| **Hash** | `hash:{sha256_hash}` | `hash:e3b0c44298fc1c...` | `hash`, `algorithm` (`SHA256` / `MD5`) |

---

## 3. Relationship Edge Taxonomy

| Edge Relationship | Source Node | Target Node | Semantic Definition |
|---|---|---|---|
| `LOGGED_IN_FROM` | `User` | `Host` / `IP` | Authentication session established on asset or from network address. |
| `EXECUTED` | `User` / `Host` | `Process` | Interactive user session or service execution of a binary. |
| `CONNECTED_TO` | `Host` / `Process` | `IP` / `Domain` | Outbound socket connection or DNS query transmission. |
| `RESOLVED_TO` | `Domain` | `IP` | DNS A/AAAA record resolution mapping FQDN to IP address. |
| `DOWNLOADED` | `Process` / `User` | `File` | Ingress payload acquisition via HTTP/HTTPS/SMB cradle. |
| `CREATED` | `Process` | `Process` / `File` | Process spawning child execution or writing binary to disk. |
| `TRIGGERED` | `Entity` / `Event` | `Alert` | Entity attribute or event telemetry tripped a detection rule/IOC. |
| `RELATED_TO` | `Alert` | `Incident` | Correlated security alert merged into parent incident cluster. |

---

## 4. Attack Timeline Specification

Milestones in the attack timeline are ordered strictly chronologically:

```json
[
  {
    "timestamp": "2026-09-06T18:23:00.248684+00:00",
    "time": "10:01:00",
    "stage": "Initial Access",
    "title": "Brute Force Authentication",
    "description": "15 failed logins detected (Source: 203.0.113.15)",
    "severity": "HIGH",
    "entity": "user:alice",
    "alert_id": "alt-scen1-001",
    "mitre_technique": "T1110.001"
  },
  {
    "timestamp": "2026-09-06T18:25:00.248684+00:00",
    "time": "10:04:00",
    "stage": "Execution",
    "title": "Encoded PowerShell Execution",
    "description": "powershell.exe -EncodedCommand payload executed by alice",
    "severity": "HIGH",
    "entity": "host:WKSTN-01.corp.internal",
    "alert_id": "alt-scen1-002",
    "mitre_technique": "T1059.001"
  }
]
```

### MITRE ATT&CK Kill-Chain Stages

1. **Initial Access**: Brute force authentication, phishing execution, valid accounts.
2. **Execution**: Command and Scripting Interpreter (PowerShell, CMD, WScript).
3. **Persistence / Privilege Escalation**: Scheduled tasks, service creation, token elevation.
4. **Defense Evasion**: Process injection, obfuscation, recovery tampering (`vssadmin delete shadows`).
5. **Credential Access**: LSASS memory dumping, Kerberoasting, password spraying.
6. **Discovery**: Network share scanning, domain account enumeration.
7. **Lateral Movement**: Remote services, PsExec, SMB lateral spread.
8. **Command and Control**: External C2 IP connection, DNS tunneling, DGA domains.
9. **Exfiltration / Impact**: High-volume data egress, data encryption.
