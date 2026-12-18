from abc import ABC, abstractmethod
from typing import Optional, List
from pydantic import BaseModel
from datetime import datetime


class IOCRecord(BaseModel):
    indicator: str
    ioc_type: str        # ip, domain, url, hash
    threat_type: str     # c2, malware, phishing, brute_force
    confidence: int      # 0 - 100
    source: str
    tags: List[str]
    first_seen: datetime
    last_seen: datetime
    description: Optional[str] = None


class ThreatIntelProvider(ABC):
    """
    Abstract adapter for threat intelligence lookups.
    Enables swapping local mock data with VirusTotal, AlienVault OTX, or MISP.
    """
    @abstractmethod
    async def lookup_ip(self, ip: str) -> Optional[IOCRecord]:
        pass

    @abstractmethod
    async def lookup_domain(self, domain: str) -> Optional[IOCRecord]:
        pass

    @abstractmethod
    async def lookup_hash(self, hash_val: str) -> Optional[IOCRecord]:
        pass
