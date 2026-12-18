from datetime import datetime
from typing import List, Dict, Any, Optional
from app.models.alert import Alert


TACTIC_MAP = {
    "RULE-DET-001": ("Initial Access", "T1110.001"),
    "RULE_BRUTE_FORCE": ("Initial Access", "T1110.001"),
    "RULE-DET-002": ("Execution", "T1059.001"),
    "RULE_SUSPICIOUS_POWERSHELL": ("Execution", "T1059.001"),
    "RULE-DET-003": ("Defense Evasion", "T1027"),
    "RULE_ENCODED_POWERSHELL": ("Defense Evasion", "T1027"),
    "RULE-DET-004": ("Credential Access", "T1003.001"),
    "RULE_CREDENTIAL_DUMPING": ("Credential Access", "T1003.001"),
    "RULE-DET-005": ("Impact", "T1490"),
    "RULE_SUSPICIOUS_PROCESS_EXEC": ("Impact", "T1490"),
    "RULE-DET-006": ("Privilege Escalation", "T1078.004"),
    "RULE_PRIVILEGE_ESCALATION": ("Privilege Escalation", "T1078.004"),
    "RULE-DET-007": ("Command and Control", "T1568.002"),
    "RULE_SUSPICIOUS_DNS": ("Command and Control", "T1568.002"),
    "RULE-DET-008": ("Lateral Movement", "T1021.002"),
    "RULE_LATERAL_MOVEMENT": ("Lateral Movement", "T1021.002"),
    "RULE-DET-009": ("Initial Access", "T1078"),
    "RULE_IMPOSSIBLE_TRAVEL": ("Initial Access", "T1078"),
    "IOC-MATCH-IP": ("Command and Control", "T1071.001"),
    "IOC-MATCH-DOMAIN": ("Command and Control", "T1071.004"),
    "IOC-MATCH-URL": ("Initial Access", "T1566.002"),
    "IOC-MATCH-HASH": ("Execution", "T1204.002"),
    "IOC-MATCH": ("Command and Control", "T1071"),
    "SEQ-COMPROMISE-CHAIN": ("Initial Access", "T1110"),
    "SEQ-RANSOMWARE-PRECURSOR": ("Impact", "T1486"),
    "SEQ-EXFILTRATION": ("Exfiltration", "T1048.003"),
    "ML-ISOFOREST-V1": ("Discovery", "T1082"),
}


class AttackTimelineBuilder:
    """
    Constructs a chronologically ordered attack timeline from correlated security alerts.
    """

    @staticmethod
    def _parse_timestamp(dt: Any) -> datetime:
        if isinstance(dt, datetime):
            return dt
        if isinstance(dt, str):
            try:
                # Handle ISO format with Z
                return datetime.fromisoformat(dt.replace("Z", "+00:00"))
            except Exception:
                pass
        return datetime.utcnow()

    def build_timeline(self, alerts: List[Alert]) -> List[Dict[str, Any]]:
        raw_items = []
        for alert in alerts:
            ts = alert.timestamp or alert.created_at
            parsed_dt = self._parse_timestamp(ts)
            rule = alert.detection_rule or alert.source_rule or ""
            
            stage, default_technique = TACTIC_MAP.get(rule, ("Execution", "T1059"))
            
            # Extract primary entity
            entities = alert.entities or {}
            primary_entity = None
            if entities.get("hosts"):
                primary_entity = f"host:{entities['hosts'][0]}"
            elif entities.get("users"):
                primary_entity = f"user:{entities['users'][0]}"
            elif entities.get("ips"):
                primary_entity = f"ip:{entities['ips'][0]}"
            elif alert.entity_id:
                primary_entity = alert.entity_id

            evidence = alert.evidence or {}
            technique = evidence.get("mitre_technique") or default_technique

            raw_items.append({
                "dt": parsed_dt,
                "timestamp": parsed_dt.isoformat(),
                "time": parsed_dt.strftime("%H:%M:%S"),
                "stage": stage,
                "title": alert.title,
                "description": alert.description or alert.title,
                "severity": alert.severity,
                "entity": primary_entity,
                "alert_id": alert.alert_id or str(alert.id),
                "mitre_technique": technique,
                "event": f"[{stage.upper()}] {alert.title} ({primary_entity or 'general'})",
            })

        # Chronological sort: earliest first
        raw_items.sort(key=lambda x: x["dt"])

        # Format items and return list without datetime object
        result = []
        for item in raw_items:
            clean = dict(item)
            clean.pop("dt", None)
            result.append(clean)
        return result


timeline_builder = AttackTimelineBuilder()
