from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class ZeekNetworkNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "zeek_network"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        if raw.get("source") in ["zeek_network", "zeek", "suricata", "bro", "network_monitor"]:
            return True
        if "id.orig_h" in raw or "id.resp_h" in raw:
            return True
        if "flow_id" in raw or "src_ip" in raw and "dest_ip" in raw and "proto" in raw:
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("ts") or raw.get("timestamp") or datetime.now(timezone.utc)
        src_ip = raw.get("id.orig_h") or raw.get("source_ip") or raw.get("src_ip")
        dst_ip = raw.get("id.resp_h") or raw.get("destination_ip") or raw.get("dest_ip") or raw.get("dst_ip")
        
        src_port = raw.get("id.orig_p") or raw.get("source_port") or raw.get("src_port")
        dst_port = raw.get("id.resp_p") or raw.get("destination_port") or raw.get("dest_port")
        proto = str(raw.get("proto") or raw.get("protocol") or "TCP").upper()

        try:
            src_port = int(src_port) if src_port is not None else None
        except (ValueError, TypeError):
            src_port = None

        try:
            dst_port = int(dst_port) if dst_port is not None else None
        except (ValueError, TypeError):
            dst_port = None

        event_type = raw.get("event_type", "network_flow")
        severity = raw.get("severity", "LOW")

        return SecurityEventCreate(
            event_id=str(raw.get("uid", raw.get("event_id"))),
            timestamp=timestamp,
            event_type=event_type,
            source=raw.get("source") or self.source_name,
            severity=severity,
            source_ip=src_ip,
            destination_ip=dst_ip,
            source_port=src_port,
            destination_port=dst_port,
            protocol=proto,
            action="FLOW_RECORDED",
            status="SUCCESS",
            raw_event=raw,
            metadata={"orig_bytes": raw.get("orig_bytes"), "resp_bytes": raw.get("resp_bytes")},
            trust_level=trust_level,
        )
