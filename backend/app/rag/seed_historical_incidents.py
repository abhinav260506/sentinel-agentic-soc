import logging
from sqlalchemy.orm import Session
from app.rag.episodic_memory import episodic_memory

logger = logging.getLogger(__name__)

HISTORICAL_INCIDENTS_SEED = [
    {
        "incident_id": "INC-2025-0042",
        "title": "Unauthenticated Jenkins RCE Initial Access & Foothold",
        "summary": "Adversary exploited an exposed, internet-facing Jenkins automation server to execute arbitrary commands, drop staging payloads, and establish an encrypted C2 beacon.",
        "root_cause": "Unauthenticated exposed Jenkins CI/CD controller vulnerable to CVE-2024-23897 (CLI file read / remote execution).",
        "mitre_techniques": ["T1190", "T1059.001", "T1071.001", "T1046"],
        "successful_mitigation": "Playbook-03 (Host Quarantine & Jenkins Version Upgrade, revocation of exposed API tokens).",
        "analyst_notes": "Forensic timeline showed attacker scanned port 8080 at 02:14, triggered exploit script at 02:19, and downloaded staging tool. Emergency ACL applied within 18 minutes prevented lateral spread.",
        "affected_assets": ["srv-build-01.corp.internal", "jenkins-dev.dmz"],
        "severity": "CRITICAL",
        "resolution_date": "2025-11-14",
    },
    {
        "incident_id": "INC-2025-0019",
        "title": "Corporate Single Sign-On Password Spraying & Credential Harvesting",
        "summary": "Multi-origin password spraying against Microsoft 365 and internal VPN portal compromising valid domain accounts.",
        "root_cause": "Stolen credentials and dictionary password spray targeting legacy basic authentication endpoints without MFA enforcement.",
        "mitre_techniques": ["T1110.001", "T1078", "T1566.001"],
        "successful_mitigation": "Playbook-01 (Account Lockout, Revocation of Active Refresh Tokens, Forced FIDO2 MFA Registration).",
        "analyst_notes": "Attacker rotated residential proxy IPs to evade simple rate limits. Behavioral detection flagged abnormal login velocity and impossible travel between Frankfurt and Singapore.",
        "affected_assets": ["vpn-gw-01.corp.internal"],
        "severity": "HIGH",
        "resolution_date": "2025-09-02",
    },
    {
        "incident_id": "INC-2025-0067",
        "title": "Lateral Movement via WMI and SMB Admin Share Execution",
        "summary": "Post-compromise lateral expansion from workstation to internal database servers using compromised service account credentials.",
        "root_cause": "Over-privileged domain service account (svc_backup) with local administrator rights across multiple workstations.",
        "mitre_techniques": ["T1021.002", "T1047", "T1003.001"],
        "successful_mitigation": "Playbook-05 (Network Subnet Microsegmentation, Kerberos Golden/Silver Ticket Purge, Service Account Privilege Deprovisioning).",
        "analyst_notes": "LSASS memory dumping was detected on staging workstation. Attacker attempted PsExec and WMI invocation against database targets before zero-trust policy severed lateral routes.",
        "affected_assets": ["WKSTN-FIN-04", "DB-PROD-02.internal"],
        "severity": "CRITICAL",
        "resolution_date": "2025-12-20",
    },
    {
        "incident_id": "INC-2025-0088",
        "title": "Stealthy Data Exfiltration via Encrypted DNS Tunneling",
        "summary": "Attacker staged proprietary database dumps and transferred data in chunked Base64 TXT queries to a rogue authoritative DNS nameserver.",
        "root_cause": "Malware beacon installed via spearphishing attachment that bypassed endpoint firewall via standard UDP port 53.",
        "mitre_techniques": ["T1048", "T1071.004", "T1083"],
        "successful_mitigation": "Playbook-07 (Authoritative DNS Sinkhole, Egress Port 53 Restriction to Internal Resolvers, Host Isolation).",
        "analyst_notes": "High query frequency and abnormal Shannon entropy on subdomains triggered the behavioral network detection rule. Sinkhole redirect captured 4.2 MB of staged exfiltration data.",
        "affected_assets": ["WKSTN-ENG-12"],
        "severity": "HIGH",
        "resolution_date": "2026-01-15",
    },
]


def seed_historical_incidents(db: Session) -> int:
    """
    Seed episodic vector memory with historical resolved incident dossiers.
    """
    count = 0
    for inc_data in HISTORICAL_INCIDENTS_SEED:
        episodic_memory.index_resolved_incident(
            db=db,
            incident_id=inc_data["incident_id"],
            title=inc_data["title"],
            summary=inc_data["summary"],
            root_cause=inc_data["root_cause"],
            mitre_techniques=inc_data["mitre_techniques"],
            successful_mitigation=inc_data["successful_mitigation"],
            analyst_notes=inc_data["analyst_notes"],
            affected_assets=inc_data["affected_assets"],
            severity=inc_data["severity"],
            resolution_date=inc_data["resolution_date"],
        )
        count += 1
    logger.info(f"Seeded {count} historical incident dossiers into episodic memory.")
    return count
