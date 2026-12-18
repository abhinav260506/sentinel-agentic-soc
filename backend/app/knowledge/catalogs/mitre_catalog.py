from typing import Dict, Any, Optional, List


VERIFIED_MITRE_CATALOG: Dict[str, Dict[str, Any]] = {
    "T1110.001": {
        "technique_id": "T1110.001",
        "technique_name": "Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversaries may guess passwords to gain access to valid accounts by repeatedly trying common or predicted passwords without account-lockout triggers.",
        "detection_guidance": "Monitor for anomalous spikes in authentication failures (Windows Event ID 4625, Linux /var/log/auth.log) from single or distributed source IPs.",
        "mitigation": "Enforce multi-factor authentication (MFA), account lockout thresholds, and strong password complexity policies.",
        "platforms": ["Windows", "Linux", "macOS", "Cloud"],
        "data_sources": ["User Account: Account Authentication", "Logon Session: Logon Session Creation"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
        "detection_guidance": "Correlate logon successes with anomalous geographic locations, unusual hours, or impossible travel speed between consecutive logins.",
        "mitigation": "Implement conditional access policies, FIDO2 hardware tokens, and least-privilege role-based access control.",
        "platforms": ["Windows", "Linux", "macOS", "SaaS", "IaaS"],
        "data_sources": ["User Account: Account Authentication", "Logon Session: Logon Session Metadata"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1059.001": {
        "technique_id": "T1059.001",
        "technique_name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting environment integrated into Windows.",
        "detection_guidance": "Enable PowerShell Script Block Logging (Event ID 4104) and Transcription (Event ID 4103). Alert on encoded arguments (-enc, -EncodedCommand) and memory injection cradles.",
        "mitigation": "Constrain language mode (ConstrainedLanguage), code signing policies, and Application Whitelisting via AppLocker or WDAC.",
        "platforms": ["Windows"],
        "data_sources": ["Command: Command Execution", "Process: Process Creation", "Script: Script Execution"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1071.001": {
        "technique_id": "T1071.001",
        "technique_name": "Web Protocols (HTTPS)",
        "tactic": "Command and Control",
        "description": "Adversaries may communicate using application layer protocols associated with web traffic (HTTP/HTTPS) to blend in with legitimate network traffic.",
        "detection_guidance": "Analyze outbound TLS connections for periodic jitter beaconing, anomalous JA3/JA3S fingerprints, and unclassified external destination domains.",
        "mitigation": "Enforce forward proxy TLS inspection, DNS sinkholing, and egress firewall filtering against known malicious reputation feeds.",
        "platforms": ["Windows", "Linux", "macOS"],
        "data_sources": ["Network Traffic: Network Connection Creation", "Network Traffic: Network Traffic Flow"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1003.001": {
        "technique_id": "T1003.001",
        "technique_name": "LSASS Memory Dump",
        "tactic": "Credential Access",
        "description": "Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS).",
        "detection_guidance": "Monitor Sysmon Event ID 10 (ProcessAccess) where TargetImage is lsass.exe with GrantedAccess 0x1010, 0x1438, or 0x1FFFFF. Alert on Minidump API calls from untrusted binaries.",
        "mitigation": "Enable LSA Protection (RunAsPPL) and Credential Guard via virtualization-based security (VBS).",
        "platforms": ["Windows"],
        "data_sources": ["Process: Process Access", "Command: Command Execution"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1021.002": {
        "technique_id": "T1021.002",
        "technique_name": "SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use valid accounts to interact with remote SMB services over TCP port 445 to move laterally between internal network systems.",
        "detection_guidance": "Monitor for anomalous connections to C$, ADMIN$, or IPC$ administrative shares (Windows Event ID 5140, 5145) from non-administrative endpoints.",
        "mitigation": "Disable SMBv1, isolate workstation-to-workstation SMB communications, and restrict administrative share access to dedicated management jump-boxes.",
        "platforms": ["Windows"],
        "data_sources": ["Network Share: Network Share Access", "Logon Session: Logon Session Creation"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1047": {
        "technique_id": "T1047",
        "technique_name": "Windows Management Instrumentation",
        "tactic": "Execution",
        "description": "Adversaries may abuse Windows Management Instrumentation (WMI) to execute malicious commands and move laterally.",
        "detection_guidance": "Monitor for process creation of wmic.exe with process call create commands, or suspicious RPC connections over port 135.",
        "mitigation": "Restrict WMI permissions to administrators and block remote WMI via Windows Defender Firewall.",
        "platforms": ["Windows"],
        "data_sources": ["Process: Process Creation", "Command: Command Execution"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
    "T1566.001": {
        "technique_id": "T1566.001",
        "technique_name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain initial access to victim systems.",
        "detection_guidance": "Inspect email gateways for anomalous sender domains, macro-enabled office files (.xlsm, .docm), or ISO/LNK archives.",
        "mitigation": "Implement email sandboxing, automated DMARC/DKIM/SPF verification, and anti-phishing user training.",
        "platforms": ["Windows", "macOS", "Linux"],
        "data_sources": ["Application Log: Email Reception", "File: File Creation"],
        "source": "MITRE ATT&CK Enterprise v14",
    },
}


def is_valid_mitre_technique(technique_id: str) -> bool:
    """Deterministic validation: The LLM must NEVER invent a technique."""
    return technique_id.upper() in VERIFIED_MITRE_CATALOG


def get_mitre_technique(technique_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve verified technique metadata from the authoritative catalog."""
    return VERIFIED_MITRE_CATALOG.get(technique_id.upper())


def search_mitre_catalog(query: str) -> List[Dict[str, Any]]:
    """Search verified MITRE techniques by keyword, ID, tactic, or description."""
    q = query.lower().strip()
    results = []
    for tid, meta in VERIFIED_MITRE_CATALOG.items():
        if (
            q in tid.lower()
            or q in meta["technique_name"].lower()
            or q in meta["tactic"].lower()
            or q in meta["description"].lower()
        ):
            results.append(meta)
    return results
