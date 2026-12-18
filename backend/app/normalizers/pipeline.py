import hashlib
import json
from typing import Dict, Any, List, Optional
from app.normalizers.base import BaseNormalizer
from app.normalizers.windows import WindowsEventNormalizer
from app.normalizers.edr import EDRNormalizer
from app.normalizers.firewall import FirewallNormalizer
from app.normalizers.dns import DNSNormalizer
from app.normalizers.iam import IAMNormalizer
from app.normalizers.cloud import CloudTrailNormalizer
from app.normalizers.network import ZeekNetworkNormalizer
from app.normalizers.generic import GenericNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


def compute_dedup_hash(event: SecurityEventCreate) -> str:
    """
    Compute a deterministic SHA-256 fingerprint over core immutable event attributes.
    Enables sub-millisecond deduplication without database overhead.
    """
    ts_str = event.timestamp.isoformat() if event.timestamp else ""
    fingerprint_parts = [
        event.source or "",
        event.event_type or "",
        ts_str,
        event.host or "",
        event.user or "",
        event.source_ip or "",
        event.destination_ip or "",
        str(event.source_port or ""),
        str(event.destination_port or ""),
        event.process_name or "",
        event.command_line or "",
        event.file_hash or "",
    ]
    fingerprint_str = "|".join(fingerprint_parts)
    return hashlib.sha256(fingerprint_str.encode("utf-8")).hexdigest()


class NormalizationPipeline:
    def __init__(self):
        self.normalizers: List[BaseNormalizer] = [
            WindowsEventNormalizer(),
            EDRNormalizer(),
            FirewallNormalizer(),
            DNSNormalizer(),
            IAMNormalizer(),
            CloudTrailNormalizer(),
            ZeekNetworkNormalizer(),
            GenericNormalizer(),  # Always last as fallback
        ]

    def normalize(
        self,
        raw_data: Dict[str, Any],
        trust_level: Optional[TrustLevelEnum] = None,
    ) -> SecurityEventCreate:
        effective_trust = trust_level or TrustLevelEnum.UNTRUSTED

        # If raw_data already specifies trust_level and no override provided
        if "trust_level" in raw_data and trust_level is None:
            try:
                effective_trust = TrustLevelEnum(raw_data["trust_level"])
            except ValueError:
                effective_trust = TrustLevelEnum.UNTRUSTED

        # Match against specialized vendor normalizers
        for normalizer in self.normalizers:
            if normalizer.can_normalize(raw_data):
                normalized = normalizer.normalize(raw_data, effective_trust)
                return normalized

        # Fallback (GenericNormalizer handles everything)
        return self.normalizers[-1].normalize(raw_data, effective_trust)


pipeline = NormalizationPipeline()
