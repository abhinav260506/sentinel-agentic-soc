from datetime import datetime, timezone, timedelta
from typing import List, Dict, Any


def get_reproducible_correlation_scenarios() -> Dict[str, Any]:
    """
    Returns reproducible alert sets for testing correlation and incident construction.
    """
    now = datetime.now(timezone.utc)

    # 1. Multi-Stage Single-Host Incident (Compromise Chain on PROD-SRV-01)
    # Expected: 4 alerts merge into 1 CRITICAL incident
    scenario_single_host_chain = [
        {
            "alert_id": "alt-scen1-001",
            "timestamp": (now - timedelta(minutes=25)).isoformat(),
            "title": "Brute Force Authentication Attempt",
            "description": "12 failed logons followed by success for user admin",
            "severity": "HIGH",
            "confidence": 90,
            "detection_rule": "RULE-DET-001",
            "source": "deterministic_rule",
            "entities": {
                "users": ["admin"],
                "hosts": ["PROD-SRV-01.corp.internal"],
                "ips": ["198.51.100.77"],
                "processes": ["logon.exe"],
            },
            "evidence": {"source_ip": "198.51.100.77", "attempts": 12},
        },
        {
            "alert_id": "alt-scen1-002",
            "timestamp": (now - timedelta(minutes=20)).isoformat(),
            "title": "Suspicious Encoded PowerShell Execution",
            "description": "powershell.exe -EncodedCommand payload executed by admin",
            "severity": "HIGH",
            "confidence": 95,
            "detection_rule": "RULE-DET-003",
            "source": "deterministic_rule",
            "entities": {
                "users": ["admin"],
                "hosts": ["PROD-SRV-01.corp.internal"],
                "ips": [],
                "processes": ["powershell.exe"],
            },
            "evidence": {"command": "powershell.exe -Enc SQBFAFgA..."},
        },
        {
            "alert_id": "alt-scen1-003",
            "timestamp": (now - timedelta(minutes=15)).isoformat(),
            "title": "LSASS Memory Credential Dumping",
            "description": "Process mimikatz.exe accessed lsass.exe memory handle",
            "severity": "CRITICAL",
            "confidence": 99,
            "detection_rule": "RULE-DET-004",
            "source": "deterministic_rule",
            "entities": {
                "users": ["admin"],
                "hosts": ["PROD-SRV-01.corp.internal"],
                "ips": [],
                "processes": ["mimikatz.exe"],
            },
            "evidence": {"target_process": "lsass.exe"},
        },
        {
            "alert_id": "alt-scen1-004",
            "timestamp": (now - timedelta(minutes=10)).isoformat(),
            "title": "Cobalt Strike C2 Beaconing Observed",
            "description": "Outbound connection to threat intel IP 198.51.100.77",
            "severity": "CRITICAL",
            "confidence": 98,
            "detection_rule": "IOC-MATCH-IP",
            "source": "ioc_match",
            "entities": {
                "users": ["admin"],
                "hosts": ["PROD-SRV-01.corp.internal"],
                "ips": ["198.51.100.77"],
                "processes": ["powershell.exe"],
            },
            "evidence": {"matched_ip": "198.51.100.77", "feed": "ThreatFox"},
        },
    ]

    # 2. Multi-Host Lateral Movement Incident (Host A -> Host B)
    # Expected: 2 alerts across HOST-ALPHA and HOST-BETA linked by common compromised user "svc_backup" and pivot IP
    scenario_lateral_movement = [
        {
            "alert_id": "alt-scen2-001",
            "timestamp": (now - timedelta(minutes=18)).isoformat(),
            "title": "Privilege Escalation via Special Privileges",
            "description": "svc_backup acquired SeDebugPrivilege on HOST-ALPHA",
            "severity": "HIGH",
            "confidence": 88,
            "detection_rule": "RULE-DET-006",
            "source": "deterministic_rule",
            "entities": {
                "users": ["svc_backup"],
                "hosts": ["HOST-ALPHA.corp.internal"],
                "ips": ["10.0.1.10"],
                "processes": ["cmd.exe"],
            },
            "evidence": {"privilege": "SeDebugPrivilege"},
        },
        {
            "alert_id": "alt-scen2-002",
            "timestamp": (now - timedelta(minutes=12)).isoformat(),
            "title": "Lateral Movement via PsExec Remote Service",
            "description": "Remote service PSEXESVC created on HOST-BETA from HOST-ALPHA (10.0.1.10) by svc_backup",
            "severity": "HIGH",
            "confidence": 92,
            "detection_rule": "RULE-DET-008",
            "source": "deterministic_rule",
            "entities": {
                "users": ["svc_backup"],
                "hosts": ["HOST-BETA.corp.internal"],
                "ips": ["10.0.1.10"],
                "processes": ["psexesvc.exe"],
            },
            "evidence": {"service_name": "PSEXESVC", "source_ip": "10.0.1.10"},
        },
    ]

    # 3. Multi-User Credential Spraying Incident
    # Expected: 3 alerts for different users (bob, charlie, dave) attacked from identical external IP 203.0.113.88
    scenario_credential_spraying = [
        {
            "alert_id": "alt-scen3-001",
            "timestamp": (now - timedelta(minutes=30)).isoformat(),
            "title": "External Password Spray Attempt on bob",
            "description": "Authentication failure burst against bob from 203.0.113.88",
            "severity": "MEDIUM",
            "confidence": 80,
            "detection_rule": "RULE-DET-001",
            "source": "deterministic_rule",
            "entities": {
                "users": ["bob"],
                "hosts": ["GATEWAY-01.corp.internal"],
                "ips": ["203.0.113.88"],
                "processes": ["sshd"],
            },
            "evidence": {"matched_ip": "203.0.113.88"},
        },
        {
            "alert_id": "alt-scen3-002",
            "timestamp": (now - timedelta(minutes=28)).isoformat(),
            "title": "External Password Spray Attempt on charlie",
            "description": "Authentication failure burst against charlie from 203.0.113.88",
            "severity": "MEDIUM",
            "confidence": 80,
            "detection_rule": "RULE-DET-001",
            "source": "deterministic_rule",
            "entities": {
                "users": ["charlie"],
                "hosts": ["GATEWAY-01.corp.internal"],
                "ips": ["203.0.113.88"],
                "processes": ["sshd"],
            },
            "evidence": {"matched_ip": "203.0.113.88"},
        },
        {
            "alert_id": "alt-scen3-003",
            "timestamp": (now - timedelta(minutes=26)).isoformat(),
            "title": "External Password Spray Attempt on dave",
            "description": "Authentication failure burst against dave from 203.0.113.88",
            "severity": "MEDIUM",
            "confidence": 80,
            "detection_rule": "RULE-DET-001",
            "source": "deterministic_rule",
            "entities": {
                "users": ["dave"],
                "hosts": ["GATEWAY-01.corp.internal"],
                "ips": ["203.0.113.88"],
                "processes": ["sshd"],
            },
            "evidence": {"matched_ip": "203.0.113.88"},
        },
    ]

    # 4. Unrelated Alerts Scenario
    # Alert X on Finance Server for user Frank vs Alert Y on Eng Server for user Grace 72 hours apart
    # Expected: MUST NOT MERGE -> Exactly 2 separate incidents
    scenario_unrelated_alerts = [
        {
            "alert_id": "alt-unrel-001",
            "timestamp": (now - timedelta(days=3)).isoformat(),
            "title": "Finance Server File Permission Anomaly",
            "description": "Suspicious file chmod by user frank on FIN-SRV",
            "severity": "MEDIUM",
            "confidence": 75,
            "detection_rule": "RULE-DET-005",
            "source": "deterministic_rule",
            "entities": {
                "users": ["frank"],
                "hosts": ["FIN-SRV.corp.internal"],
                "ips": ["10.50.1.5"],
                "processes": ["chmod"],
            },
            "evidence": {},
        },
        {
            "alert_id": "alt-unrel-002",
            "timestamp": now.isoformat(),
            "title": "Engineering Server DGA Query",
            "description": "Suspicious DNS query for random DGA domain by user grace on ENG-SRV",
            "severity": "HIGH",
            "confidence": 85,
            "detection_rule": "RULE-DET-007",
            "source": "deterministic_rule",
            "entities": {
                "users": ["grace"],
                "hosts": ["ENG-SRV.corp.internal"],
                "ips": ["10.80.2.9"],
                "processes": ["curl"],
            },
            "evidence": {"domain": "xk9128374nmzqwp10.top"},
        },
    ]

    return {
        "scenario_single_host_chain": scenario_single_host_chain,
        "scenario_lateral_movement": scenario_lateral_movement,
        "scenario_credential_spraying": scenario_credential_spraying,
        "scenario_unrelated_alerts": scenario_unrelated_alerts,
    }
