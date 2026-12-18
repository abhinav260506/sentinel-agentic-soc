from datetime import datetime, timezone, timedelta
from typing import Optional, Dict
from app.providers.threat_intel.base import ThreatIntelProvider, IOCRecord


class LocalThreatIntelProvider(ThreatIntelProvider):
    """
    Offline local threat intelligence database.
    Operates 100% locally with zero external API calls.
    """
    def __init__(self):
        now = datetime.now(timezone.utc)
        self.ip_db: Dict[str, IOCRecord] = {
            "198.51.100.42": IOCRecord(
                indicator="198.51.100.42",
                ioc_type="ip",
                threat_type="c2_server",
                confidence=95,
                source="InternalThreatDB_Synthetic",
                tags=["cobalt_strike", "c2", "high_reputation_threat"],
                first_seen=now - timedelta(days=14),
                last_seen=now,
                description="Known active Cobalt Strike C2 controller",
            ),
            "203.0.113.15": IOCRecord(
                indicator="203.0.113.15",
                ioc_type="ip",
                threat_type="brute_force_botnet",
                confidence=85,
                source="InternalThreatDB_Synthetic",
                tags=["ssh_brute_force", "scanner"],
                first_seen=now - timedelta(days=7),
                last_seen=now,
                description="Distributed credential stuffing endpoint",
            ),
        }

        self.domain_db: Dict[str, IOCRecord] = {
            "malicious-c2-beacon.com": IOCRecord(
                indicator="malicious-c2-beacon.com",
                ioc_type="domain",
                threat_type="c2_domain",
                confidence=92,
                source="InternalThreatDB_Synthetic",
                tags=["dns_beaconing", "apt29_sim"],
                first_seen=now - timedelta(days=30),
                last_seen=now,
                description="High frequency DGA beaconing destination",
            ),
        }

        self.hash_db: Dict[str, IOCRecord] = {
            "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0": IOCRecord(
                indicator="a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0",
                ioc_type="hash",
                threat_type="credential_dumper",
                confidence=99,
                source="InternalThreatDB_Synthetic",
                tags=["mimikatz", "credential_dump", "lsass"],
                first_seen=now - timedelta(days=60),
                last_seen=now,
                description="Mimikatz LSASS injection binary",
            )
        }

    async def lookup_ip(self, ip: str) -> Optional[IOCRecord]:
        return self.ip_db.get(ip)

    async def lookup_domain(self, domain: str) -> Optional[IOCRecord]:
        return self.domain_db.get(domain.lower())

    async def lookup_hash(self, hash_val: str) -> Optional[IOCRecord]:
        return self.hash_db.get(hash_val.lower())
