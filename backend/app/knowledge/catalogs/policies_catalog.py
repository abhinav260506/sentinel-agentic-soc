from typing import Dict, Any, List


SECURITY_POLICIES_CATALOG: List[Dict[str, Any]] = [
    {
        "document_id": "DOC-POLICY-ACCESS-01",
        "title": "Corporate Information Security Policy: Identity & Access Governance",
        "collection": "security_policy",
        "source": "InfoSec_Governance_Manual_2026",
        "version": "4.1",
        "author": "Chief Information Security Officer",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# Corporate Identity & Access Governance Policy
## 1. Password Complexity & Rotation
- Passwords must contain a minimum of 16 characters with uppercase, lowercase, numbers, and symbols.
- Accounts are locked for 30 minutes following 5 consecutive failed authentication attempts.
- Password reuse is prohibited for the previous 24 passwords.

## 2. Multi-Factor Authentication (MFA) Requirements
- All external access to corporate assets, VPN, SSO, and SaaS applications requires phishing-resistant MFA (FIDO2 WebAuthn or push with number matching).
- SMS and voice call MFA are strictly prohibited for production access.
- Any bypass or emergency break-glass account access requires simultaneous notification to the SOC Manager.
""",
    },
    {
        "document_id": "DOC-POLICY-IR-02",
        "title": "Corporate Information Security Policy: Incident Response SLAs & Prioritization",
        "collection": "security_policy",
        "source": "InfoSec_Governance_Manual_2026",
        "version": "3.0",
        "author": "Head of Security Operations",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# Incident Response SLAs and Prioritization Matrix
## 1. Priority Tiers and Response Times
- Priority P1 (Critical): Active compromise, ransomware, domain controller access, C2 beaconing. Mean Time to Acknowledge (MTTA) <= 10 minutes; Containment SLA <= 30 minutes.
- Priority P2 (High): Lateral movement, credential dumping on single endpoint, privilege escalation. MTTA <= 30 minutes; Containment SLA <= 2 hours.
- Priority P3 (Medium): Multiple failed brute-force attempts, policy violations. MTTA <= 2 hours.
- Priority P4 (Low): Informational, false-positive triage, port scan probes. MTTA <= 24 hours.

## 2. Escalation Paths
- All P1 incidents immediately trigger an automated PagerDuty alert to the on-call Incident Commander.
- Legal and Executive teams must be briefed within 2 hours of confirmed data exfiltration.
""",
    },
    {
        "document_id": "DOC-POLICY-CONTAINMENT-03",
        "title": "Corporate Information Security Policy: Containment & Eradication Authority Matrix",
        "collection": "security_policy",
        "source": "InfoSec_Governance_Manual_2026",
        "version": "2.2",
        "author": "VP of Infrastructure & Security",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# Containment and Eradication Authority Matrix
## 1. Analyst Autonomous Authority
- Tier-1 and Tier-2 SOC Analysts possess pre-approved authorization to:
  1. Block external IP addresses and sinkhole malicious domains at perimeter firewalls.
  2. Invalidate active user sessions and force password resets for standard non-executive users.
  3. Isolate single employee workstations showing active C2 beaconing.

## 2. Actions Requiring SOC Manager or CISO Approval
- The following actions strictly require explicit approval from a SOC Manager or Admin:
  1. Isolating critical production database servers or Domain Controllers.
  2. Revoking credentials of Executive Leadership or Service Accounts running critical pipelines.
  3. Disabling core public-facing e-commerce or customer API gateways.
""",
    },
]
