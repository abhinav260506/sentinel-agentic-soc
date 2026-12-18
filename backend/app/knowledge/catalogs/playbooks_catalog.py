from typing import Dict, Any, List


SOC_PLAYBOOKS_CATALOG: List[Dict[str, Any]] = [
    {
        "document_id": "DOC-PLAYBOOK-BRUTE-FORCE-01",
        "title": "SOC Incident Playbook: Distributed Brute Force & Credential Compromise",
        "collection": "soc_playbook",
        "source": "Corporate_SOC_SOP_v2.4",
        "version": "2.4",
        "author": "Principal Incident Commander",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# Distributed Brute Force & Credential Compromise Playbook
## 1. Triage & Scoping
- Identify affected account(s) and originating source IP addresses.
- Correlate authentication logs (Event 4625 failed vs 4624 success).
- Verify whether successful authentication occurred after consecutive failures.

## 2. Immediate Containment
- Revoke active Kerberos TGT and OAuth2 refresh tokens immediately for the compromised account.
- Initiate temporary account disablement or force immediate password reset via Active Directory / Azure AD.
- Push immediate firewall block for originating external IP address at the edge perimeter.

## 3. Eradication & Remediation
- Review user mailbox audit logs and inbox forwarding rules to detect persistence.
- Mandate FIDO2 hardware token MFA enrollment for the affected user.
- Scan user workstations for installed remote access tools or keyloggers.
""",
    },
    {
        "document_id": "DOC-PLAYBOOK-C2-BEACONING-02",
        "title": "SOC Incident Playbook: Adversary Command & Control (C2) Beaconing",
        "collection": "soc_playbook",
        "source": "Corporate_SOC_SOP_v2.4",
        "version": "2.4",
        "author": "Lead Threat Hunter",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# Adversary Command & Control (C2) Beaconing Playbook
## 1. Triage & Scoping
- Identify communicating endpoint, destination IP/domain, port, and outbound protocol.
- Calculate communication intervals to detect periodic beaconing jitter.
- Inspect executing process (e.g. powershell.exe, rundll32.exe) and parent process hierarchy.

## 2. Immediate Containment
- Issue EDR host isolation to sever all non-security network communications.
- Sinkhole the destination domain at the internal recursive DNS resolver.
- Block the destination IP address across all corporate egress proxy firewalls.

## 3. Forensic Evidence Collection
- Acquire live volatile memory dump (RAM) from the endpoint before rebooting.
- Extract process command line, loaded DLL modules, and establish memory handle traces.
- Collect disk triage image capturing MFT, Event Logs, and Prefetch files.
""",
    },
    {
        "document_id": "DOC-PLAYBOOK-CREDENTIAL-DUMPING-03",
        "title": "SOC Incident Playbook: OS Credential Dumping & LSASS Tampering",
        "collection": "soc_playbook",
        "source": "Corporate_SOC_SOP_v2.4",
        "version": "2.4",
        "author": "Security Engineering Lead",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# OS Credential Dumping & LSASS Tampering Playbook
## 1. Triage & Scoping
- Verify Sysmon Event ID 10 or EDR alert indicating ProcessAccess to lsass.exe.
- Identify the source binary, executing user account, and injected memory rights.
- Determine whether plaintext credentials, NTLM hashes, or Kerberos tickets were extracted.

## 2. Immediate Containment
- Isolate the originating host immediately from the local subnet.
- Terminate the rogue process and suspend all child processes.
- Force immediate password rotation for all accounts logged into the affected host within the last 48 hours.

## 3. Enterprise Remediation
- Execute domain-wide KRBTGT account password double-rotation (spaced 24 hours apart).
- Ensure LSA Protection (RunAsPPL) and Windows Defender Credential Guard are enabled via GPO.
- Re-image the compromised host from a clean golden image.
""",
    },
    {
        "document_id": "DOC-PLAYBOOK-LATERAL-MOVEMENT-04",
        "title": "SOC Incident Playbook: Lateral Movement via Remote SMB & Administrative Shares",
        "collection": "soc_playbook",
        "source": "Corporate_SOC_SOP_v2.4",
        "version": "2.4",
        "author": "Senior Forensic Analyst",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# Lateral Movement via Remote SMB & Administrative Shares Playbook
## 1. Triage & Scoping
- Map all endpoints receiving connections over port 445 (SMB) from the patient-zero host.
- Correlate Windows Event 5140/5145 for accesses to C$, ADMIN$, and IPC$ shares.
- Identify binary drops or remote service creations (Event ID 7045).

## 2. Immediate Containment
- Isolate all target workstations and servers identified in the lateral movement path.
- Enforce network microsegmentation blocking port 445 between workstation VLANs.
- Invalidate all privileged domain and local administrator credentials.

## 3. Post-Incident Review
- Audit local administrator password solution (LAPS) compliance across all endpoints.
- Restrict remote RPC and SMB administration to dedicated Privileged Access Workstations (PAWs).
""",
    },
]
