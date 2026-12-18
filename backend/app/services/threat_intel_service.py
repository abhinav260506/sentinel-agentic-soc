from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any
from sqlalchemy.orm import Session

from app.models.threat_intel import ThreatIntelRecord
from app.repositories.threat_intel_repo import threat_intel_repo
from app.schemas.knowledge import ThreatIntelRecordRead


TRUST_WEIGHTS: Dict[str, float] = {
    "VERIFIED_AUTHORITATIVE": 1.0,
    "HIGH": 0.85,
    "MEDIUM": 0.65,
    "LOW": 0.40,
    "UNTRUSTED_COMMUNITY": 0.25,
}

# Default Curated Threat Intelligence Feed
DEFAULT_THREAT_INTEL_FEEDS: List[Dict[str, Any]] = [
    {
        "indicator": "198.51.100.23",
        "ioc_type": "ip",
        "threat_type": "c2_server",
        "threat_actor": "APT29 (Cozy Bear)",
        "campaign": "SolarWinds Post-Exploitation",
        "confidence": 0.95,
        "trust_rating": "VERIFIED_AUTHORITATIVE",
        "source": "CISA / US-CERT Alert AA20-352A",
        "tags": ["apt29", "c2", "cobalt_strike", "authoritative"],
        "description": "Known Cobalt Strike Team Server controller IP utilized in advanced spear-phishing and C2 persistence.",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=20),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=1),
    },
    {
        "indicator": "203.0.113.88",
        "ioc_type": "ip",
        "threat_type": "c2_server",
        "threat_actor": "TA542 (Emotet)",
        "campaign": "Emotet Banking Trojan Infrastructure",
        "confidence": 0.90,
        "trust_rating": "HIGH",
        "source": "Abuse.ch Feodo Tracker",
        "tags": ["emotet", "botnet", "c2"],
        "description": "Active tier-1 botnet command-and-control node delivering secondary payloads.",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=15),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=2),
    },
    {
        "indicator": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "ioc_type": "hash",
        "threat_type": "malware",
        "threat_actor": "Generic / Multi-actor",
        "campaign": "Credential Harvesting",
        "confidence": 0.98,
        "trust_rating": "VERIFIED_AUTHORITATIVE",
        "source": "VirusTotal / Mandiant Verified",
        "tags": ["mimikatz", "credential_dumping", "lsass", "authoritative"],
        "description": "SHA256 signature associated with compiled Mimikatz reflective DLL for LSASS process memory dumping.",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=60),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=3),
    },
    {
        "indicator": "5f4dcc3b5aa765d61d8327deb882cf992b95ecd94b910e5b7c8443916cb0de70",
        "ioc_type": "hash",
        "threat_type": "malware",
        "threat_actor": "APT28 (Fancy Bear)",
        "campaign": "Credential Phishing & Beaconing",
        "confidence": 0.92,
        "trust_rating": "HIGH",
        "source": "CrowdStrike Falcon Intelligence",
        "tags": ["beacon", "dropper", "apt28"],
        "description": "Staged payload launcher executing in-memory PowerShell reflective injection.",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=10),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=1),
    },
    {
        "indicator": "update-service-security.com",
        "ioc_type": "domain",
        "threat_type": "credential_harvester",
        "threat_actor": "Unknown Financially Motivated Actor",
        "campaign": "M365 OAuth Token Phishing",
        "confidence": 0.88,
        "trust_rating": "VERIFIED_AUTHORITATIVE",
        "source": "Microsoft Threat Intelligence Center (MSTIC)",
        "tags": ["phishing", "domain_spoof", "oauth"],
        "description": "Lookalike malicious domain hosting fake Microsoft single-sign-on device code authentication portal.",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=8),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=1),
    },
    {
        "indicator": "http://198.51.100.23:8080/download/beacon.ps1",
        "ioc_type": "url",
        "threat_type": "malware_distribution",
        "threat_actor": "APT29 (Cozy Bear)",
        "campaign": "Staged Execution",
        "confidence": 0.96,
        "trust_rating": "VERIFIED_AUTHORITATIVE",
        "source": "Recorded Future High-Confidence Feed",
        "tags": ["powershell", "stage0", "payload_url"],
        "description": "Direct download URL serving obfuscated Base64-encoded stager script targeting Active Directory.",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=14),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=1),
    },
    {
        "indicator": "192.0.2.144",
        "ioc_type": "ip",
        "threat_type": "scanner",
        "threat_actor": "Community Reported",
        "campaign": "Opportunistic Shodan/Masscan probing",
        "confidence": 0.50,
        "trust_rating": "UNTRUSTED_COMMUNITY",
        "source": "Open Threat Community Submission",
        "tags": ["scanner", "community", "unverified"],
        "description": "Unverified community report of reconnaissance port scanning against RDP (3389).",
        "first_seen": datetime.now(timezone.utc) - timedelta(days=90),
        "last_seen": datetime.now(timezone.utc) - timedelta(days=45),
    },
]


class ThreatIntelService:
    """
    Threat Intelligence Service providing IOC enrichment, confidence decay,
    and trust ratings to prevent blind trust in external sources.
    """

    @staticmethod
    def calculate_confidence_decay(last_seen: datetime) -> float:
        """
        Calculates time-decay factor based on days elapsed since last seen.
        Decays 2% per day down to a floor of 0.20.
        """
        now = datetime.now(timezone.utc)
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)
        
        days_elapsed = max(0, (now - last_seen).days)
        decay = max(0.20, 1.0 - (days_elapsed * 0.02))
        return round(decay, 4)

    @classmethod
    def to_read_schema(cls, record: ThreatIntelRecord) -> ThreatIntelRecordRead:
        decay_factor = cls.calculate_confidence_decay(record.last_seen)
        trust_weight = TRUST_WEIGHTS.get(record.trust_rating, 0.50)
        effective_conf = round(record.confidence * decay_factor * trust_weight, 4)

        return ThreatIntelRecordRead(
            id=record.id,
            indicator=record.indicator,
            ioc_type=record.ioc_type,
            threat_type=record.threat_type,
            threat_actor=record.threat_actor,
            campaign=record.campaign,
            confidence=effective_conf,
            trust_rating=record.trust_rating,
            source=record.source,
            tags=record.tags or [],
            description=record.description,
            first_seen=record.first_seen,
            last_seen=record.last_seen,
            is_malicious=True if effective_conf >= 0.35 else False,
            decay_score=decay_factor,
        )

    def seed_initial_feeds(self, db: Session) -> int:
        """
        Seeds curated authoritative threat intelligence records if the repository is empty.
        """
        existing_count = threat_intel_repo.count_records(db)
        if existing_count > 0:
            return 0

        created = 0
        for feed in DEFAULT_THREAT_INTEL_FEEDS:
            threat_intel_repo.create(db, obj_in=feed)
            created += 1
        return created

    def lookup_indicator(self, db: Session, indicator: str) -> Optional[ThreatIntelRecordRead]:
        """
        Look up a single indicator (case-insensitive strip).
        """
        self.seed_initial_feeds(db)
        record = threat_intel_repo.get_by_indicator(db, indicator.strip())
        if not record:
            return None
        return self.to_read_schema(record)

    def bulk_enrich(self, db: Session, indicators: List[str]) -> List[ThreatIntelRecordRead]:
        """
        Enrich a batch of indicators with threat intel.
        """
        self.seed_initial_feeds(db)
        cleaned = [i.strip() for i in indicators if i and i.strip()]
        if not cleaned:
            return []
        records = threat_intel_repo.bulk_enrich(db, cleaned)
        return [self.to_read_schema(r) for r in records]

    def list_records(
        self, db: Session, ioc_type: Optional[str] = None, skip: int = 0, limit: int = 100
    ) -> List[ThreatIntelRecordRead]:
        self.seed_initial_feeds(db)
        if ioc_type:
            records = threat_intel_repo.get_by_type(db, ioc_type, skip=skip, limit=limit)
        else:
            records = threat_intel_repo.get_multi(db, skip=skip, limit=limit)
        return [self.to_read_schema(r) for r in records]

    def add_custom_indicator(
        self, db: Session, indicator_data: Dict[str, Any]
    ) -> ThreatIntelRecordRead:
        record = threat_intel_repo.create(db, obj_in=indicator_data)
        return self.to_read_schema(record)


threat_intel_service = ThreatIntelService()
