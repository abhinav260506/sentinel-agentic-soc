from typing import Dict, Any, Optional
from datetime import datetime, timezone
from app.providers.threat_intel.local import LocalThreatIntelProvider
from app.services.threat_intel_service import DEFAULT_THREAT_INTEL_FEEDS, ThreatIntelService, TRUST_WEIGHTS

_intel_provider = LocalThreatIntelProvider()


async def lookup_indicator_intel(indicator: str, ioc_type: str) -> Optional[Dict[str, Any]]:
    """
    Tool: Look up reputation, threat type, trust rating, confidence decay, and attribution for an indicator.
    Combines Phase 6 authoritative intelligence feeds with local provider fallbacks.
    """
    clean_indicator = indicator.strip()

    # 1. Check Phase 6 Curated Feed
    for feed in DEFAULT_THREAT_INTEL_FEEDS:
        if feed["indicator"].lower() == clean_indicator.lower():
            decay = ThreatIntelService.calculate_confidence_decay(feed["last_seen"])
            trust_weight = TRUST_WEIGHTS.get(feed.get("trust_rating", "HIGH"), 0.85)
            effective_conf = round(feed["confidence"] * decay * trust_weight * 100, 1)

            return {
                "indicator": feed["indicator"],
                "ioc_type": feed["ioc_type"],
                "threat_type": feed["threat_type"],
                "threat_actor": feed.get("threat_actor"),
                "campaign": feed.get("campaign"),
                "confidence": effective_conf,
                "trust_rating": feed.get("trust_rating", "VERIFIED_AUTHORITATIVE"),
                "decay_score": decay,
                "source": feed["source"],
                "tags": feed.get("tags", []),
                "description": feed.get("description", ""),
            }

    # 2. Fall back to local provider
    record = None
    ioc_type_lower = ioc_type.lower()
    if ioc_type_lower in ["ip", "ipv4"]:
        record = await _intel_provider.lookup_ip(clean_indicator)
    elif ioc_type_lower in ["domain", "fqdn"]:
        record = await _intel_provider.lookup_domain(clean_indicator)
    elif ioc_type_lower in ["hash", "sha256", "md5"]:
        record = await _intel_provider.lookup_hash(clean_indicator)

    if not record:
        return None

    return {
        "indicator": record.indicator,
        "ioc_type": record.ioc_type,
        "threat_type": record.threat_type,
        "confidence": record.confidence,
        "trust_rating": "HIGH",
        "decay_score": 1.0,
        "source": record.source,
        "tags": record.tags,
        "description": record.description,
    }
