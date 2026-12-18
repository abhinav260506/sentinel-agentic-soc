"""
Trust Classification Layer for AI Security Gateway.
Enforces zero-trust data provenance: all data ingested by or presented to LLM agents
is classified into an unambiguous trust tier to prevent untrusted inputs from acquiring
privileged execution status.
"""

from enum import Enum
from typing import Dict, Any, Optional


class TrustLevel(str, Enum):
    INTERNAL_VERIFIED = "INTERNAL_VERIFIED"          # Authoritative system instructions, schemas, core rules
    AUTHORITATIVE_INTEL = "AUTHORITATIVE_INTEL"      # Signed CISA, NIST, MITRE ATT&CK official feeds
    COMMUNITY_FEED = "COMMUNITY_FEED"                # Third-party OSINT, community IoC feeds (medium trust)
    UNTRUSTED_TELEMETRY = "UNTRUSTED_TELEMETRY"      # Ingested logs, host event logs, process command lines, DNS
    UNTRUSTED_USER_INPUT = "UNTRUSTED_USER_INPUT"    # Freeform analyst prompts, search queries, triage notes


class TrustClassifier:
    """
    Evaluates provenance and metadata of incoming data items to assign the appropriate TrustLevel.
    """

    @staticmethod
    def classify_source(source: str, metadata: Optional[Dict[str, Any]] = None) -> TrustLevel:
        """
        Classifies trust based on source identifier and associated metadata.
        """
        if not source:
            return TrustLevel.UNTRUSTED_TELEMETRY

        src_lower = source.strip().lower()
        meta = metadata or {}

        # 1. Internal / System sources
        if src_lower in ["system", "core_rules", "detection_engine", "ground_truth_db", "internal"]:
            return TrustLevel.INTERNAL_VERIFIED

        # 2. Authoritative threat intelligence feeds
        if src_lower in ["mitre_attck", "cisa_known_exploited", "nist_nvd", "authoritative_intel"]:
            return TrustLevel.AUTHORITATIVE_INTEL

        # 3. Community threat intelligence feeds
        if src_lower in ["alienvault_otx", "virustotal_community", "abuseipdb", "threat_exchange", "community_osint"]:
            return TrustLevel.COMMUNITY_FEED

        # 4. User inputs (chat, free-form queries, analyst notes)
        if src_lower in ["analyst_chat", "user_input", "chat_query", "analyst_notes", "api_query"]:
            return TrustLevel.UNTRUSTED_USER_INPUT

        # 5. Telemetry & Logs (EDR, Windows Event Log, Firewall, Syslog, DNS, CloudTrail)
        return TrustLevel.UNTRUSTED_TELEMETRY

    @staticmethod
    def classify_event(event: Dict[str, Any]) -> TrustLevel:
        """
        Classifies incoming security telemetry event.
        """
        source = event.get("source", "")
        # Telemetry is strictly untrusted data from an attacker-controllable environment
        return TrustClassifier.classify_source(source, event)

    @staticmethod
    def is_trusted(trust_level: TrustLevel) -> bool:
        """
        Returns True only if the trust level is authoritative internal or verified reference data.
        """
        return trust_level in [TrustLevel.INTERNAL_VERIFIED, TrustLevel.AUTHORITATIVE_INTEL]


trust_classifier = TrustClassifier()
