from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class GenericNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "generic_json"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        # Fallback normalizer, can always attempt normalization
        return True

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("timestamp") or raw.get("@timestamp") or datetime.now(timezone.utc)
        event_type = raw.get("event_type") or raw.get("type") or "security_event"
        source = raw.get("source") or raw.get("vendor") or self.source_name
        severity = raw.get("severity") or "INFORMATIONAL"

        src_port = raw.get("source_port") or raw.get("src_port")
        dst_port = raw.get("destination_port") or raw.get("dest_port")
        try:
            src_port = int(src_port) if src_port is not None else None
        except (ValueError, TypeError):
            src_port = None

        try:
            dst_port = int(dst_port) if dst_port is not None else None
        except (ValueError, TypeError):
            dst_port = None

        pid = raw.get("process_id") or raw.get("pid")
        try:
            pid = int(pid) if pid is not None else None
        except (ValueError, TypeError):
            pid = None

        return SecurityEventCreate(
            event_id=str(raw.get("event_id")) if raw.get("event_id") and isinstance(raw.get("event_id"), str) else None,
            timestamp=timestamp,
            event_type=event_type,
            source=source,
            severity=severity,
            host=raw.get("host") or raw.get("hostname"),
            user=raw.get("user") or raw.get("username"),
            source_ip=raw.get("source_ip") or raw.get("src_ip"),
            destination_ip=raw.get("destination_ip") or raw.get("dest_ip") or raw.get("dst_ip"),
            source_port=src_port,
            destination_port=dst_port,
            protocol=raw.get("protocol") or raw.get("proto"),
            process_name=raw.get("process_name") or raw.get("process"),
            process_id=pid,
            parent_process=raw.get("parent_process") or raw.get("parent"),
            command_line=raw.get("command_line") or raw.get("cmd"),
            file_hash=raw.get("file_hash") or raw.get("hash"),
            file_path=raw.get("file_path") or raw.get("path"),
            domain=raw.get("domain"),
            url=raw.get("url"),
            action=raw.get("action"),
            status=raw.get("status"),
            raw_event=raw,
            metadata=raw.get("metadata", {}),
            trust_level=trust_level,
        )
