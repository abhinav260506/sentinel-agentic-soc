from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class DNSNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "core_dns"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        if raw.get("source") in ["core_dns", "dns", "bind", "infoblox", "route53"]:
            return True
        if "query" in raw and ("record_type" in raw or "rcode" in raw or "qtype" in raw):
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("timestamp") or datetime.now(timezone.utc)
        domain = raw.get("domain") or raw.get("query") or raw.get("qname")
        src_ip = raw.get("source_ip") or raw.get("client_ip") or raw.get("src_ip")
        dst_ip = raw.get("destination_ip") or raw.get("dns_server") or raw.get("dest_ip")
        host = raw.get("host") or raw.get("client_host")
        user = raw.get("user")

        rcode = raw.get("rcode") or raw.get("response_code") or "NOERROR"
        qtype = raw.get("record_type") or raw.get("qtype") or "A"
        answers = raw.get("answers") or raw.get("resolved_ip")

        severity = "INFORMATIONAL"
        if "beacon" in str(domain).lower() or "tunnel" in str(domain).lower() or "dga" in str(domain).lower():
            severity = "HIGH"

        return SecurityEventCreate(
            event_id=str(raw.get("event_id")) if raw.get("event_id") and isinstance(raw.get("event_id"), str) else None,
            timestamp=timestamp,
            event_type="dns_query",
            source=raw.get("source") or self.source_name,
            severity=severity,
            host=host,
            user=user,
            source_ip=src_ip,
            destination_ip=dst_ip,
            destination_port=53,
            protocol="UDP",
            domain=domain,
            action="RESOLVED" if rcode == "NOERROR" else "DENIED",
            status="SUCCESS" if rcode == "NOERROR" else "FAILURE",
            raw_event=raw,
            metadata={"record_type": qtype, "rcode": rcode, "answers": answers},
            trust_level=trust_level,
        )
