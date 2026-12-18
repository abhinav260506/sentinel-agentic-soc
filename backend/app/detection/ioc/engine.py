from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
import uuid
from pydantic import BaseModel, Field

from app.models.event import SecurityEvent


class IOCRecord(BaseModel):
    indicator: str
    ioc_type: str  # ip, domain, url, file_hash
    threat_type: str  # c2_server, ransomware, credential_stealer, botnet, web_shell
    severity: str = "HIGH"  # MEDIUM, HIGH, CRITICAL
    confidence: int = Field(90, ge=0, le=100)
    source: str = "InternalThreatDB"
    tags: List[str] = Field(default_factory=list)
    description: str = ""
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class IOCDetectionEngine:
    """
    High-performance in-memory indicator matching engine.
    Matches IPs, domains, URLs, and file hashes against threat intelligence records.
    """

    def __init__(self):
        self.ip_store: Dict[str, IOCRecord] = {}
        self.domain_store: Dict[str, IOCRecord] = {}
        self.url_store: Dict[str, IOCRecord] = {}
        self.hash_store: Dict[str, IOCRecord] = {}
        self._seed_threat_intel()

    def _seed_threat_intel(self):
        now = datetime.now(timezone.utc)

        # 1. Malicious IP Indicators
        ip_iocs = [
            IOCRecord(
                indicator="198.51.100.42",
                ioc_type="ip",
                threat_type="c2_controller",
                severity="CRITICAL",
                confidence=98,
                source="AbuseCH_ThreatFox",
                tags=["cobalt_strike", "c2", "team_server"],
                description="Active Cobalt Strike C2 controller hosting malleable C2 profile",
                first_seen=now - timedelta(days=30),
                last_seen=now,
            ),
            IOCRecord(
                indicator="203.0.113.15",
                ioc_type="ip",
                threat_type="brute_force_botnet",
                severity="HIGH",
                confidence=88,
                source="EmergingThreats_CompromisedIPs",
                tags=["ssh_brute_force", "rdp_scanner"],
                description="Known botnet worker scanning RDP and SSH perimeter services",
                first_seen=now - timedelta(days=14),
                last_seen=now,
            ),
            IOCRecord(
                indicator="198.51.100.99",
                ioc_type="ip",
                threat_type="data_exfiltration_sink",
                severity="CRITICAL",
                confidence=95,
                source="AlienVault_OTX",
                tags=["exfiltration", "shadow_c2"],
                description="High-capacity egress endpoint used in data staging & exfiltration",
                first_seen=now - timedelta(days=7),
                last_seen=now,
            ),
        ]
        for item in ip_iocs:
            self.ip_store[item.indicator] = item

        # 2. Malicious Domain Indicators
        domain_iocs = [
            IOCRecord(
                indicator="malicious-c2-beacon.com",
                ioc_type="domain",
                threat_type="dga_c2_domain",
                severity="CRITICAL",
                confidence=96,
                source="Mandiant_AdvThreats",
                tags=["apt29_sim", "dns_beaconing"],
                description="DGA beaconing domain observed in multi-stage persistence campaigns",
                first_seen=now - timedelta(days=45),
                last_seen=now,
            ),
            IOCRecord(
                indicator="shadow-c2.net",
                ioc_type="domain",
                threat_type="c2_domain",
                severity="HIGH",
                confidence=90,
                source="InternalThreatDB",
                tags=["covert_channel", "dns_tunnel"],
                description="Domain utilized for covert DNS tunneling and heartbeat verification",
                first_seen=now - timedelta(days=10),
                last_seen=now,
            ),
            IOCRecord(
                indicator="evil-attacker-c2.xyz",
                ioc_type="domain",
                threat_type="c2_domain",
                severity="CRITICAL",
                confidence=95,
                source="AbuseCH_URLhaus",
                tags=["ransomware_c2", "lockbit"],
                description="Ransomware coordination rendezvous domain",
                first_seen=now - timedelta(days=20),
                last_seen=now,
            ),
        ]
        for item in domain_iocs:
            self.domain_store[item.indicator.lower()] = item

        # 3. Malicious URLs
        url_iocs = [
            IOCRecord(
                indicator="http://198.51.100.42/bEaC",
                ioc_type="url",
                threat_type="c2_payload_stager",
                severity="CRITICAL",
                confidence=99,
                source="AbuseCH_URLhaus",
                tags=["powershell_cradle", "payload_delivery"],
                description="PowerShell WebClient staging URI hosting second-stage DLL",
                first_seen=now - timedelta(days=5),
                last_seen=now,
            ),
            IOCRecord(
                indicator="http://evil-attacker-c2.xyz/drop.exe",
                ioc_type="url",
                threat_type="malware_dropper",
                severity="CRITICAL",
                confidence=98,
                source="AlienVault_OTX",
                tags=["dropper", "exe"],
                description="Malicious executable payload drop URI",
                first_seen=now - timedelta(days=12),
                last_seen=now,
            ),
        ]
        for item in url_iocs:
            self.url_store[item.indicator.lower()] = item

        # 4. Malicious File Hashes (SHA-256, MD5)
        hash_iocs = [
            IOCRecord(
                indicator="a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0",
                ioc_type="file_hash",
                threat_type="credential_dumper",
                severity="CRITICAL",
                confidence=99,
                source="VirusTotal_HighConfidence",
                tags=["mimikatz", "lsass_dump"],
                description="Mimikatz 2.2 release binary (sekurlsa::logonpasswords)",
                first_seen=now - timedelta(days=90),
                last_seen=now,
            ),
            IOCRecord(
                indicator="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ioc_type="file_hash",
                threat_type="ransomware_encryptor",
                severity="CRITICAL",
                confidence=99,
                source="InternalThreatDB",
                tags=["ransomware", "encryptor"],
                description="Known LockBit 3.0 ransomware payload hash",
                first_seen=now - timedelta(days=60),
                last_seen=now,
            ),
            IOCRecord(
                indicator="f4c5e6d7a8b90123456789abcdef0123456789abcdef0123456789abcdef0123",
                ioc_type="file_hash",
                threat_type="web_shell",
                severity="CRITICAL",
                confidence=98,
                source="CISA_Alerts",
                tags=["china_chopper", "webshell"],
                description="China Chopper ASPX web shell dropped via SQL injection vulnerability",
                first_seen=now - timedelta(days=40),
                last_seen=now,
            ),
        ]
        for item in hash_iocs:
            self.hash_store[item.indicator.lower()] = item

    def register_ioc(self, ioc: IOCRecord):
        """Add or update an indicator in the store."""
        t = ioc.ioc_type.lower()
        if t == "ip":
            self.ip_store[ioc.indicator] = ioc
        elif t == "domain":
            self.domain_store[ioc.indicator.lower()] = ioc
        elif t == "url":
            self.url_store[ioc.indicator.lower()] = ioc
        elif t in ["file_hash", "hash"]:
            self.hash_store[ioc.indicator.lower()] = ioc

    def get_metadata(self) -> Dict[str, Any]:
        """Return counts and summary metadata of the IOC database."""
        return {
            "total_indicators": len(self.ip_store) + len(self.domain_store) + len(self.url_store) + len(self.hash_store),
            "ip_indicators": len(self.ip_store),
            "domain_indicators": len(self.domain_store),
            "url_indicators": len(self.url_store),
            "hash_indicators": len(self.hash_store),
        }

    def evaluate_event(self, event: SecurityEvent) -> List[Dict[str, Any]]:
        """
        Scan a SecurityEvent across all 4 indicator categories.
        Returns a list of alert dictionaries if matches are discovered.
        """
        alerts = []
        raw = event.raw_event or {}

        # 1. IP Matching (source_ip, destination_ip, dest_ip, raw IPs)
        candidate_ips = set()
        for ip in [event.source_ip, event.destination_ip, getattr(event, "dest_ip", None)]:
            if ip:
                candidate_ips.add(ip.strip())
        if "src_ip" in raw and raw["src_ip"]:
            candidate_ips.add(str(raw["src_ip"]).strip())
        if "dst_ip" in raw and raw["dst_ip"]:
            candidate_ips.add(str(raw["dst_ip"]).strip())

        for ip in candidate_ips:
            if ip in self.ip_store:
                match = self.ip_store[ip]
                alerts.append(self._create_ioc_alert(event, match, matched_field="ip", matched_val=ip))

        # 2. Domain Matching
        candidate_domains = set()
        if event.domain:
            candidate_domains.add(event.domain.lower().strip())
        if "query" in raw and raw["query"]:
            candidate_domains.add(str(raw["query"]).lower().strip())
        # Parse domain from URL if available
        if event.url:
            for d in self.domain_store:
                if d in event.url.lower():
                    candidate_domains.add(d)

        for domain in candidate_domains:
            if domain in self.domain_store:
                match = self.domain_store[domain]
                alerts.append(self._create_ioc_alert(event, match, matched_field="domain", matched_val=domain))

        # 3. URL Matching
        candidate_urls = set()
        if event.url:
            candidate_urls.add(event.url.lower().strip())
        if "url" in raw and raw["url"]:
            candidate_urls.add(str(raw["url"]).lower().strip())
        cmd = event.command_line or ""
        for u in self.url_store:
            if u in cmd.lower():
                candidate_urls.add(u)

        for url in candidate_urls:
            if url in self.url_store:
                match = self.url_store[url]
                alerts.append(self._create_ioc_alert(event, match, matched_field="url", matched_val=url))

        # 4. Hash Matching
        candidate_hashes = set()
        if event.file_hash:
            candidate_hashes.add(event.file_hash.lower().strip())
        for h_key in ["hash", "sha256", "md5", "FileHash"]:
            if h_key in raw and raw[h_key]:
                candidate_hashes.add(str(raw[h_key]).lower().strip())

        for h in candidate_hashes:
            if h in self.hash_store:
                match = self.hash_store[h]
                alerts.append(self._create_ioc_alert(event, match, matched_field="file_hash", matched_val=h))

        return alerts

    def _create_ioc_alert(
        self, event: SecurityEvent, ioc: IOCRecord, matched_field: str, matched_val: str
    ) -> Dict[str, Any]:
        primary_entity = (
            f"ip:{matched_val}"
            if matched_field == "ip"
            else (f"host:{event.host}" if event.host else f"user:{event.user}")
        )
        return {
            "alert_id": str(uuid.uuid4()),
            "title": f"[{ioc.severity}] Threat Intel IOC Match: {ioc.threat_type.upper()} ({matched_val})",
            "description": f"Observed telemetry matched known malicious {ioc.ioc_type.upper()} '{matched_val}' from threat feed '{ioc.source}'. Threat details: {ioc.description}",
            "severity": ioc.severity,
            "confidence": ioc.confidence,
            "source": "ioc_match",
            "detection_rule": f"IOC_MATCH_{ioc.ioc_type.upper()}_{ioc.threat_type.upper()}",
            "source_rule": f"IOC_MATCH_{ioc.ioc_type.upper()}",
            "entity_id": primary_entity,
            "entities": {
                "users": [event.user] if event.user else [],
                "hosts": [event.host] if event.host else [],
                "ips": [ip for ip in [event.source_ip, event.destination_ip, matched_val if matched_field == "ip" else None] if ip],
                "processes": [event.process_name] if event.process_name else [],
            },
            "evidence": {
                "matched_field": matched_field,
                "matched_value": matched_val,
                "ioc_record": ioc.model_dump(mode="json"),
                "matched_event_ids": [event.event_id] if event.event_id else [],
                "event_timestamp": event.timestamp.isoformat() if event.timestamp else None,
            },
            "status": "NEW",
            "timestamp": event.timestamp or datetime.now(timezone.utc),
        }


ioc_engine = IOCDetectionEngine()
