import re
import math
from typing import Optional, Dict, Any, List, Tuple
from datetime import datetime, timezone, timedelta
from app.models.event import SecurityEvent


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts: Dict[str, int] = {}
    for char in data:
        counts[char] = counts.get(char, 0) + 1
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


class DetectionRule:
    rule_id: str = ""
    name: str = ""
    severity: str = "MEDIUM"
    confidence: int = 80
    mitre_tactics: List[str] = []
    mitre_techniques: List[str] = []
    description: str = ""

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        """
        Evaluate rule against event and optional historical context events.
        Returns evidence dictionary if matched, or None.
        """
        raise NotImplementedError


class BruteForceRule(DetectionRule):
    rule_id = "RULE_BRUTE_FORCE"
    name = "Authentication Brute Force / Password Guessing"
    severity = "HIGH"
    confidence = 90
    mitre_tactics = ["TA0006 - Credential Access"]
    mitre_techniques = ["T1110.001 (Password Guessing)", "T1110.003 (Password Spraying)"]
    description = "Detects multiple failed logon attempts followed by potential compromise within a short time window."

    THRESHOLD = 3
    WINDOW_MINUTES = 10

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        is_failure = (
            event.event_type in ["authentication_failed", "logon_failed"]
            or (event.source == "windows_security" and event.raw_event.get("EventID") == 4625)
            or event.action == "deny"
        )
        if not is_failure:
            return None

        # Check context events for same user or same source_ip
        target_user = (event.user or "").lower()
        source_ip = event.source_ip or ""
        cutoff = (event.timestamp or datetime.now(timezone.utc)) - timedelta(minutes=self.WINDOW_MINUTES)

        recent_failures = []
        for ctx in context_events:
            if ctx.timestamp and ctx.timestamp >= cutoff:
                ctx_fail = (
                    ctx.event_type in ["authentication_failed", "logon_failed"]
                    or (ctx.source == "windows_security" and ctx.raw_event.get("EventID") == 4625)
                )
                if ctx_fail:
                    if (target_user and (ctx.user or "").lower() == target_user) or (source_ip and ctx.source_ip == source_ip):
                        recent_failures.append(ctx)

        # Include current event if not in context
        if event not in recent_failures:
            recent_failures.append(event)

        if len(recent_failures) >= self.THRESHOLD:
            return {
                "rule_id": self.rule_id,
                "failure_count": len(recent_failures),
                "threshold": self.THRESHOLD,
                "target_user": target_user,
                "source_ip": source_ip,
                "matched_event_ids": [e.event_id for e in recent_failures if e.event_id],
                "summary": f"Observed {len(recent_failures)} failed authentications within {self.WINDOW_MINUTES}m for user '{target_user}' from IP '{source_ip}'",
            }
        return None


class SuspiciousPowerShellRule(DetectionRule):
    rule_id = "RULE_SUSPICIOUS_POWERSHELL"
    name = "Suspicious PowerShell Execution"
    severity = "HIGH"
    confidence = 92
    mitre_tactics = ["TA0002 - Execution", "TA0005 - Defense Evasion"]
    mitre_techniques = ["T1059.001 (PowerShell)", "T1564 (Hide Artifacts)"]
    description = "Detects PowerShell spawned with suspicious flags such as download cradles, hidden window, or policy bypass."

    SUSPICIOUS_PATTERNS = [
        r"-nop\b",
        r"-noprofile\b",
        r"-noni\b",
        r"-noninteractive\b",
        r"-w\s+hidden\b",
        r"-windowstyle\s+hidden\b",
        r"downloadstring\b",
        r"downloadfile\b",
        r"net\.webclient\b",
        r"invoke-expression\b",
        r"\biex\b",
        r"system\.net\.httpwebrequest\b",
        r"certutil\s+(-urlcache|-f)\b",
    ]

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        cmd = (event.command_line or "").lower()
        proc = (event.process_name or "").lower()

        if not cmd and not proc:
            return None

        is_ps = "powershell" in proc or "pwsh" in proc or "powershell" in cmd

        matched_patterns = []
        for pat in self.SUSPICIOUS_PATTERNS:
            if re.search(pat, cmd, re.IGNORECASE):
                matched_patterns.append(pat)

        # Trigger if powershell execution contains at least one suspicious pattern
        # OR if command line contains download cradle even without powershell.exe name
        if (is_ps and len(matched_patterns) >= 1) or len(matched_patterns) >= 2:
            return {
                "rule_id": self.rule_id,
                "command_line": event.command_line,
                "process_name": event.process_name,
                "matched_patterns": matched_patterns,
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "summary": f"PowerShell command line matched suspicious indicators: {', '.join(matched_patterns)}",
            }
        return None


class EncodedPowerShellRule(DetectionRule):
    rule_id = "RULE_ENCODED_POWERSHELL"
    name = "Obfuscated / Base64 Encoded PowerShell Command"
    severity = "HIGH"
    confidence = 95
    mitre_tactics = ["TA0002 - Execution", "TA0005 - Defense Evasion"]
    mitre_techniques = ["T1059.001 (PowerShell)", "T1027 (Obfuscated Files or Information)"]
    description = "Detects PowerShell execution with -EncodedCommand or -Enc flag carrying base64 payloads."

    ENCODED_PATTERNS = [
        r"-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
    ]

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        cmd = event.command_line or ""
        proc = (event.process_name or "").lower()

        is_ps = "powershell" in proc or "pwsh" in proc or "powershell" in cmd.lower()

        for pat in self.ENCODED_PATTERNS:
            match = re.search(pat, cmd, re.IGNORECASE)
            if match and (is_ps or len(match.group(0)) > 24):
                return {
                    "rule_id": self.rule_id,
                    "command_line": event.command_line,
                    "encoded_snippet": match.group(0)[:80] + "...",
                    "matched_event_ids": [event.event_id] if event.event_id else [],
                    "summary": "Detected Base64 encoded payload passed to PowerShell CLI",
                }
        return None


class CredentialDumpingRule(DetectionRule):
    rule_id = "RULE_CREDENTIAL_DUMPING"
    name = "OS Credential Dumping / LSASS Memory Access"
    severity = "CRITICAL"
    confidence = 98
    mitre_tactics = ["TA0006 - Credential Access"]
    mitre_techniques = ["T1003.001 (LSASS Memory)", "T1003.002 (Security Account Manager)"]
    description = "Detects access to LSASS memory or execution of credential extraction tools such as Mimikatz or ProcDump."

    DUMP_TOOLS = [
        r"\bmimikatz\b",
        r"\bsekurlsa\b",
        r"\bprocdump(?:\.exe)?\s+(?:-ma\s+)?lsass\b",
        r"\bcomsvcs\.dll[,\s]+#?24\b",
        r"\bpwdump\b",
        r"\bwce\.exe\b",
    ]

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        cmd = (event.command_line or "").lower()
        proc = (event.process_name or "").lower()
        raw = event.raw_event or {}

        # 1. Process name or command line check
        for pat in self.DUMP_TOOLS:
            if re.search(pat, cmd) or re.search(pat, proc):
                return {
                    "rule_id": self.rule_id,
                    "process_name": event.process_name,
                    "command_line": event.command_line,
                    "matched_event_ids": [event.event_id] if event.event_id else [],
                    "summary": f"Detected known credential dumping utility invocation: {proc or cmd}",
                }

        # 2. Raw EDR / Sysmon handle target check
        target = str(raw.get("target_process") or raw.get("TargetImage") or "").lower()
        access_mask = str(raw.get("access_mask") or raw.get("GrantedAccess") or "")
        if "lsass" in target and (access_mask in ["0x1010", "0x1438", "0x1f0fff", "0x1fffff"] or event.event_type == "credential_access"):
            return {
                "rule_id": self.rule_id,
                "target_process": target,
                "access_mask": access_mask,
                "process_name": event.process_name,
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "summary": f"Process '{event.process_name}' acquired handle with full memory read rights ({access_mask}) to lsass.exe",
            }

        return None


class SuspiciousProcessExecRule(DetectionRule):
    rule_id = "RULE_SUSPICIOUS_PROCESS_EXEC"
    name = "Suspicious System Utility / Recovery Tampering"
    severity = "HIGH"
    confidence = 92
    mitre_tactics = ["TA0040 - Impact", "TA0005 - Defense Evasion"]
    mitre_techniques = ["T1490 (Inhibit System Recovery)", "T1033 (System Owner/User Discovery)"]
    description = "Detects tampering with Volume Shadow Copies, boot recovery, or high-risk administrative discovery utilities."

    SUSPICIOUS_CMDS = [
        (r"vssadmin(?:\.exe)?\s+delete\s+shadows", "VSSADMIN Volume Shadow Copy Deletion (Ransomware Precursor)", "CRITICAL"),
        (r"bcdedit(?:\.exe)?\s+/set\s+.*bootstatuspolicy", "BCDEDIT Boot Recovery Invalidation", "HIGH"),
        (r"wbadmin(?:\.exe)?\s+delete\s+catalog", "WBADMIN Backup Catalog Deletion", "CRITICAL"),
        (r"reg(?:\.exe)?\s+save\s+hklm\\(sam|system|security)", "Registry SAM Hive Dumping", "CRITICAL"),
        (r"whoami(?:\.exe)?\s+/priv", "User Privilege Enumeration", "LOW"),
    ]

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        cmd = (event.command_line or "").lower()
        if not cmd:
            return None

        for pat, reason, sev in self.SUSPICIOUS_CMDS:
            if re.search(pat, cmd, re.IGNORECASE):
                return {
                    "rule_id": self.rule_id,
                    "command_line": event.command_line,
                    "reason": reason,
                    "recommended_severity": sev,
                    "matched_event_ids": [event.event_id] if event.event_id else [],
                    "summary": f"Suspicious administrative execution: {reason}",
                }
        return None


class PrivilegeEscalationRule(DetectionRule):
    rule_id = "RULE_PRIVILEGE_ESCALATION"
    name = "Privilege Escalation / Token Elevation / IAM Policy Grant"
    severity = "HIGH"
    confidence = 90
    mitre_tactics = ["TA0004 - Privilege Escalation", "TA0003 - Persistence"]
    mitre_techniques = ["T1078.004 (Cloud Accounts)", "T1098 (Account Manipulation)", "T1134 (Access Token Manipulation)"]
    description = "Detects delegation of dangerous Windows privileges or anomalous cloud IAM policy attachments."

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        raw = event.raw_event or {}
        cmd = (event.command_line or "").lower()

        # 1. Windows Event ID 4672 with sensitive privileges
        if event.source == "windows_security" and raw.get("EventID") == 4672:
            privs = str(raw.get("PrivilegeList") or "")
            if any(p in privs for p in ["SeDebugPrivilege", "SeImpersonatePrivilege", "SeTcbPrivilege", "SeBackupPrivilege"]):
                return {
                    "rule_id": self.rule_id,
                    "user": event.user,
                    "host": event.host,
                    "privileges": privs,
                    "matched_event_ids": [event.event_id] if event.event_id else [],
                    "summary": f"Special administrative privileges assigned to logon session for user '{event.user}': {privs}",
                }

        # 2. Cloud IAM Privilege Escalation
        if event.source in ["aws_cloudtrail", "cloud_audit"]:
            action = (event.action or "").lower()
            if action in ["attachuserpolicy", "attachrolepolicy", "putuserpolicy", "createrole"]:
                policy = str(raw.get("policyArn") or raw.get("policyDocument") or "").lower()
                if "administratoraccess" in policy or "*:*" in policy or "fullaccess" in policy:
                    return {
                        "rule_id": self.rule_id,
                        "action": event.action,
                        "user": event.user,
                        "policy": policy,
                        "matched_event_ids": [event.event_id] if event.event_id else [],
                        "summary": f"User '{event.user}' performed high-privilege IAM grant: {event.action} -> {policy}",
                    }

        return None


class SuspiciousDNSRule(DetectionRule):
    rule_id = "RULE_SUSPICIOUS_DNS"
    name = "Suspicious DNS Resolution / High Entropy DGA"
    severity = "HIGH"
    confidence = 88
    mitre_tactics = ["TA0011 - Command and Control"]
    mitre_techniques = ["T1071.004 (DNS C2)", "T1568.002 (Domain Generation Algorithms)"]
    description = "Detects queries to high-entropy domains characteristic of DGAs or known malicious C2 domain names."

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        if event.event_type not in ["dns_query", "dns_lookup"] and event.source not in ["core_dns", "bind", "dns"]:
            return None

        domain = event.domain or (event.raw_event or {}).get("query")
        if not domain:
            return None

        # Exclude common internal domains
        if domain.endswith(".local") or domain.endswith(".internal") or domain.endswith(".corp"):
            return None

        # Calculate Shannon entropy on domain label
        first_label = domain.split(".")[0]
        entropy = shannon_entropy(first_label)

        # Check for DGA: length > 20 and entropy > 3.8
        if len(first_label) >= 20 and entropy >= 3.8:
            return {
                "rule_id": self.rule_id,
                "domain": domain,
                "entropy": round(entropy, 2),
                "length": len(first_label),
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "summary": f"DNS query for high-entropy DGA domain candidate '{domain}' (entropy={entropy:.2f}, length={len(first_label)})",
            }

        # Check for explicit malicious keywords in domain
        if any(keyword in domain.lower() for keyword in ["c2-beacon", "malicious-c2", "cobalt-beacon", "exfil-tunnel"]):
            return {
                "rule_id": self.rule_id,
                "domain": domain,
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "summary": f"DNS resolution request targeting suspicious C2 domain name pattern: {domain}",
            }

        return None


class LateralMovementRule(DetectionRule):
    rule_id = "RULE_LATERAL_MOVEMENT"
    name = "Lateral Movement via PsExec / Remote Service / WMI"
    severity = "HIGH"
    confidence = 92
    mitre_tactics = ["TA0008 - Lateral Movement"]
    mitre_techniques = ["T1021.002 (SMB/Windows Admin Shares)", "T1543.003 (Windows Service)", "T1047 (WMI)"]
    description = "Detects PsExec service installation, remote administrative share mapping, or WMI process spawn."

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        proc = (event.process_name or "").lower()
        cmd = (event.command_line or "").lower()
        raw = event.raw_event or {}

        # 1. PsExec process or service creation (Event ID 7045)
        is_psexec = (
            "psexec" in proc
            or "psexesvc" in proc
            or "psexec" in cmd
            or (raw.get("EventID") == 7045 and "psexesvc" in str(raw.get("ServiceName", "")).lower())
            or (event.source == "windows_system" and "psexesvc" in str(raw.get("ServiceName", "")).lower())
        )
        if is_psexec:
            return {
                "rule_id": self.rule_id,
                "technique": "PsExec Execution",
                "process_name": event.process_name,
                "command_line": event.command_line,
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "summary": f"PsExec remote administration tool execution detected on host '{event.host}'",
            }

        # 2. WMI Remote Process Creation
        if "wmic" in proc and ("process call create" in cmd or "/node:" in cmd):
            return {
                "rule_id": self.rule_id,
                "technique": "WMI Remote Process Creation",
                "process_name": event.process_name,
                "command_line": event.command_line,
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "summary": f"Remote WMI process creation invoked: {event.command_line}",
            }

        return None


class ImpossibleTravelRule(DetectionRule):
    rule_id = "RULE_IMPOSSIBLE_TRAVEL"
    name = "Impossible Travel / Geographically Infeasible Logins"
    severity = "HIGH"
    confidence = 85
    mitre_tactics = ["TA0001 - Initial Access", "TA0006 - Credential Access"]
    mitre_techniques = ["T1078 (Valid Accounts)"]
    description = "Detects rapid successive logins for the same user identity from different public IP addresses within an impossible timeframe."

    MAX_TIME_DIFF_MINUTES = 15

    def evaluate(self, event: SecurityEvent, context_events: List[SecurityEvent]) -> Optional[Dict[str, Any]]:
        if event.event_type not in ["authentication_success", "logon_success", "user_authenticated"]:
            if not (event.source == "windows_security" and (event.raw_event or {}).get("EventID") == 4624):
                return None

        user = (event.user or "").lower()
        curr_ip = event.source_ip
        curr_time = event.timestamp or datetime.now(timezone.utc)

        if not user or not curr_ip:
            return None

        # Ignore local private addresses RFC1918
        if curr_ip.startswith("10.") or curr_ip.startswith("192.168.") or curr_ip.startswith("172.16.") or curr_ip == "127.0.0.1":
            return None

        cutoff = curr_time - timedelta(minutes=self.MAX_TIME_DIFF_MINUTES)

        for ctx in context_events:
            if ctx.event_id == event.event_id:
                continue
            if (ctx.user or "").lower() == user and ctx.source_ip and ctx.source_ip != curr_ip:
                # Must be a public IP
                if not (ctx.source_ip.startswith("10.") or ctx.source_ip.startswith("192.168.") or ctx.source_ip == "127.0.0.1"):
                    if ctx.timestamp and ctx.timestamp >= cutoff:
                        time_diff_sec = abs((curr_time - ctx.timestamp).total_seconds())
                        return {
                            "rule_id": self.rule_id,
                            "user": user,
                            "first_ip": ctx.source_ip,
                            "second_ip": curr_ip,
                            "time_difference_sec": round(time_diff_sec),
                            "matched_event_ids": [ctx.event_id, event.event_id] if ctx.event_id and event.event_id else [],
                            "summary": f"User '{user}' authenticated from distinct external IPs '{ctx.source_ip}' and '{curr_ip}' within {round(time_diff_sec/60, 1)} minutes",
                        }

        return None


ALL_RULES: List[DetectionRule] = [
    BruteForceRule(),
    SuspiciousPowerShellRule(),
    EncodedPowerShellRule(),
    CredentialDumpingRule(),
    SuspiciousProcessExecRule(),
    PrivilegeEscalationRule(),
    SuspiciousDNSRule(),
    LateralMovementRule(),
    ImpossibleTravelRule(),
]
