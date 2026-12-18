# Synthetic Security Scenarios Catalog (Phase 2)

The platform provides 10 built-in synthetic attack scenarios. These scenarios generate multi-source telemetry that can be replayed in real time to evaluate ingestion, normalization, correlation, and multi-agent reasoning.

---

## Scenario Catalog

### 1. `scenario_01_brute_force`: Distributed Brute Force & Compromise
- **Category**: Credential Access & Initial Access
- **MITRE TTPs**: `T1110.001 (Password Guessing)`, `T1078 (Valid Accounts)`
- **Telemetry Sequence**:
  - `10:01`: 15 consecutive failed logins (`EventID 4625`, source IP `203.0.113.15`)
  - `10:03`: Successful logon for user `alice` from anomalous IP (`EventID 4624`)

### 2. `scenario_02_encoded_powershell`: Obfuscated Encoded PowerShell Execution
- **Category**: Execution & Defense Evasion
- **MITRE TTPs**: `T1059.001 (PowerShell)`, `T1027 (Obfuscated Files or Information)`
- **Telemetry Sequence**:
  - `10:04`: `powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgAIAAo...` spawned by `explorer.exe`

### 3. `scenario_03_lsass_dump`: LSASS Memory Credential Dumping
- **Category**: Credential Access
- **MITRE TTPs**: `T1003.001 (OS Credential Dumping: LSASS Memory)`
- **Telemetry Sequence**:
  - `10:09`: `mimikatz.exe` opens memory handle on `lsass.exe` with access mask `0x1010`

### 4. `scenario_04_cobalt_strike_c2`: Cobalt Strike C2 Beaconing & DNS Tunneling
- **Category**: Command and Control
- **MITRE TTPs**: `T1071.001 (Web Protocols)`, `T1071.004 (DNS Tunneling)`
- **Telemetry Sequence**:
  - `10:06`: DNS resolution for `malicious-c2-beacon.com`
  - `10:07`: Outbound TLS session to `198.51.100.42:443` (140 KB RX / 5 KB TX)

### 5. `scenario_05_ransomware_precursor`: Ransomware Precursor & Shadow Copy Deletion
- **Category**: Impact & Defense Evasion
- **MITRE TTPs**: `T1490 (Inhibit System Recovery)`, `T1486 (Data Encrypted for Impact)`
- **Telemetry Sequence**:
  - `10:15`: `vssadmin.exe delete shadows /all /quiet`
  - `10:16`: Rapid file extension rename and cipher activity on file shares

### 6. `scenario_06_lateral_psexec`: Lateral Movement via PsExec Remote Service
- **Category**: Lateral Movement
- **MITRE TTPs**: `T1021.002 (SMB/Windows Admin Shares)`, `T1543.003 (Windows Service)`
- **Telemetry Sequence**:
  - `10:20`: Administrative share access to `\\DC-01\ADMIN$`
  - `10:21`: Windows Event ID 7045: Service `PSEXESVC` installed on Domain Controller

### 7. `scenario_07_cloud_iam_escalation`: AWS Cloud IAM Privilege Escalation
- **Category**: Privilege Escalation & Persistence
- **MITRE TTPs**: `T1098 (Account Manipulation)`, `T1078.004 (Cloud Accounts)`
- **Telemetry Sequence**:
  - `10:25`: AWS CloudTrail `CreateAccessKey` for user `dev-contractor`
  - `10:26`: `AttachUserPolicy` with `AdministratorAccess` ARN

### 8. `scenario_08_data_exfiltration`: Massive Cloud Data Exfiltration via HTTPS
- **Category**: Exfiltration
- **MITRE TTPs**: `T1567.002 (Exfiltration to Cloud Storage)`, `T1048 (Exfiltration Over Alternative Protocol)`
- **Telemetry Sequence**:
  - `10:30`: 4.2 GB egress stream over outbound TLS to cloud storage endpoint

### 9. `scenario_09_sqli_webshell`: SQL Injection & Web Shell Drop
- **Category**: Initial Access & Persistence
- **MITRE TTPs**: `T1190 (Exploit Public-Facing Application)`, `T1505.003 (Web Shell)`
- **Telemetry Sequence**:
  - `10:35`: HTTP request containing `' UNION SELECT ... INTO OUTFILE '/var/www/html/shell.php'`
  - `10:36`: Outbound command execution triggered through dropped script

### 10. `scenario_10_insider_mass_download`: Insider Threat: Off-Hours Mass File Download
- **Category**: Collection & Exfiltration
- **MITRE TTPs**: `T1039 (Data from Network Shared Drive)`, `T1052.001 (Exfiltration over USB)`
- **Telemetry Sequence**:
  - `02:00`: Off-hours SSO login for corporate employee
  - `02:15`: `robocopy.exe` transferring 500 legal/intellectual property documents to local USB drive

---

## Replaying Scenarios via API

```bash
POST /api/v1/events/scenarios/{scenario_id}/replay
Authorization: Bearer <token>
```
Replays the sequence through the complete normalization and deduplication pipeline, storing records with `trust_level="SYSTEM_GENERATED"`.
