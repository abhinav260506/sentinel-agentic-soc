from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class FirewallNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "palo_alto_fw"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        if raw.get("source") in ["palo_alto_fw", "firewall", "fortinet", "cisco_asa", "checkpoint"]:
            return True
        if "src_ip" in raw and "dst_ip" in raw and ("action" in raw or "proto" in raw):
            return True
        if "bytes_sent" in raw and "bytes_received" in raw:
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("timestamp") or raw.get("time_generated") or datetime.now(timezone.utc)
        src_ip = raw.get("source_ip") or raw.get("src_ip") or raw.get("src")
        dst_ip = raw.get("destination_ip") or raw.get("dest_ip") or raw.get("dst_ip") or raw.get("dst")
        
        src_port = raw.get("source_port") or raw.get("src_port") or raw.get("sport")
        dst_port = raw.get("destination_port") or raw.get("dest_port") or raw.get("dst_port") or raw.get("dport")
        proto = raw.get("protocol") or raw.get("proto") or "TCP"
        host = raw.get("host") or raw.get("device_name") or raw.get("src_host")
        user = raw.get("user") or raw.get("src_user")

        try:
            src_port = int(src_port) if src_port is not None else None
        except (ValueError, TypeError):
            src_port = None

        try:
            dst_port = int(dst_port) if dst_port is not None else None
        except (ValueError, TypeError):
            dst_port = None

        raw_action = str(raw.get("action", "ALLOWED")).upper()
        action = "BLOCKED" if raw_action in ["BLOCK", "DENY", "DROP", "BLOCKED"] else "ALLOWED"
        status = "FAILURE" if action == "BLOCKED" else "SUCCESS"
        severity = raw.get("severity", "LOW" if action == "ALLOWED" else "MEDIUM")

        threat_name = raw.get("threat_name") or raw.get("threat")
        if threat_name or "c2" in str(raw.get("category", "")).lower():
            severity = "CRITICAL"
            action = "BLOCKED"

        return SecurityEventCreate(
            event_id=str(raw.get("event_id")) if raw.get("event_id") and isinstance(raw.get("event_id"), str) else None,
            timestamp=timestamp,
            event_type="network_flow",
            source=raw.get("source") or self.source_name,
            severity=severity,
            host=host,
            user=user,
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol=proto,
            action=action,
            status=status,
            raw_event=raw,
            metadata={
                "bytes_in": raw.get("bytes_in", raw.get("bytes_received")),
                "bytes_out": raw.get("bytes_out", raw.get("bytes_sent")),
                "threat": threat_name,
            },
            trust_level=trust_level,
        )
