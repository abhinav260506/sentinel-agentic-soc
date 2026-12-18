from typing import Dict, Any, List


DETECTION_RULES_CATALOG: List[Dict[str, Any]] = [

    {
        "document_id": "DOC-RULE-SIGMA-POWERSHELL-ENCODED",
        "title": "SIGMA Detection Rule: Suspicious Encoded PowerShell Execution",
        "collection": "detection_rule",
        "source": "SigmaHQ_Core_Rules_2026",
        "version": "1.3",
        "author": "Detection Engineering Team",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# SIGMA Rule: Suspicious Encoded PowerShell Execution
## Rule Metadata
- ID: a89c1042-881c-4b51-87a2-f831f28b49e2
- Severity: High
- Status: Production
- Tags: attack.execution, attack.t1059.001

## Detection Logic
```yaml
logsource:
  category: process_creation
  product: windows
detection:
  selection_proc:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  selection_flags:
    CommandLine|contains:
      - ' -e '
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection_proc and selection_flags
```

## False Positives & Tuning
- System administration deployment scripts (SCCM, Ansible) using base64. Whitelist signed company certificates.
""",
    },
    {
        "document_id": "DOC-RULE-SIGMA-LSASS-ACCESS",
        "title": "SIGMA Detection Rule: Suspicious LSASS Memory Handle Acquisition (Mimikatz)",
        "collection": "detection_rule",
        "source": "SigmaHQ_Core_Rules_2026",
        "version": "2.0",
        "author": "Detection Engineering Team",
        "trust_level": "VERIFIED_AUTHORITATIVE",
        "raw_content": """# SIGMA Rule: Suspicious LSASS Memory Handle Acquisition
## Rule Metadata
- ID: 5e638342-990a-4c22-b911-c91726a11029
- Severity: Critical
- Status: Production
- Tags: attack.credential_access, attack.t1003.001

## Detection Logic
```yaml
logsource:
  product: windows
  service: sysmon
detection:
  selection:
    EventID: 10
    TargetImage|endswith: '\\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1438'
      - '0x1FFFFF'
  filter:
    SourceImage|endswith:
      - '\\csrss.exe'
      - '\\svchost.exe'
      - '\\MsMpEng.exe'
  condition: selection and not filter
```

## Response Guidance
- Immediately sever host network adapter and trigger RAM acquisition.
""",
    },
]
SIGMA_DETECTION_RULES_CATALOG = DETECTION_RULES_CATALOG
