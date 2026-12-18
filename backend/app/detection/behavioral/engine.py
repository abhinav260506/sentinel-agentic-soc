from typing import Dict, Any, List, Optional
from datetime import datetime, timezone, timedelta
import uuid

from app.models.event import SecurityEvent


class CachedEvent:
    def __init__(self, event: Any):
        self.event_id = str(getattr(event, "event_id", "") or "")
        self.timestamp = getattr(event, "timestamp", datetime.now(timezone.utc))
        self.event_type = str(getattr(event, "event_type", "") or "")
        self.source = str(getattr(event, "source", "") or "")
        self.host = getattr(event, "host", None)
        self.user = getattr(event, "user", None)
        self.source_ip = getattr(event, "source_ip", None)
        self.destination_ip = getattr(event, "destination_ip", None)
        self.process_name = getattr(event, "process_name", None)
        self.command_line = getattr(event, "command_line", None)
        self.action = getattr(event, "action", None)
        raw = getattr(event, "raw_event", {})
        self.raw_event = dict(raw) if isinstance(raw, dict) else {}


class SequenceState:
    def __init__(self, entity_key: str):
        self.entity_key = entity_key
        self.events: List[CachedEvent] = []
        self.stages_matched: set = set()
        self.last_updated = datetime.now(timezone.utc)

    def add_event(self, event: Any):
        cached = event if isinstance(event, CachedEvent) else CachedEvent(event)
        self.events.append(cached)
        self.last_updated = cached.timestamp or datetime.now(timezone.utc)

    def prune_older_than(self, cutoff: datetime):
        self.events = [e for e in self.events if (e.timestamp or self.last_updated) >= cutoff]


class BehavioralDetectionEngine:
    """
    Temporal, entity-based sequence detection engine.
    Tracks state transitions over time across entities (users, hosts, source IPs).
    """

    WINDOW_MINUTES = 30

    def __init__(self):
        # Entity states: entity_key -> SequenceState
        self.states: Dict[str, SequenceState] = {}

    def reset(self):
        """Clear all entity states."""
        self.states.clear()

    def _get_entity_keys(self, event: Any) -> List[str]:
        keys = []
        if getattr(event, "user", None):
            keys.append(f"user:{event.user.lower()}")
        if getattr(event, "host", None):
            keys.append(f"host:{event.host.lower()}")
        if getattr(event, "source_ip", None):
            keys.append(f"ip:{event.source_ip}")
        return keys

    def evaluate_event(
        self, event: Any, context_events: Optional[List[Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Ingest event into entity sequence tracker and check for completed behavioral chains.
        """
        alerts = []
        cached_event = event if isinstance(event, CachedEvent) else CachedEvent(event)
        event_time = cached_event.timestamp or datetime.now(timezone.utc)
        cutoff = event_time - timedelta(minutes=self.WINDOW_MINUTES)

        entity_keys = self._get_entity_keys(cached_event)
        if not entity_keys:
            return alerts

        # Incorporate historical context events as CachedEvents
        all_events_to_track = [e if isinstance(e, CachedEvent) else CachedEvent(e) for e in (context_events or [])]
        if not any(e.event_id == cached_event.event_id for e in all_events_to_track if e.event_id):
            all_events_to_track.append(cached_event)

        for key in entity_keys:
            if key not in self.states:
                self.states[key] = SequenceState(key)
            state = self.states[key]

            # Populate state with relevant events for this entity
            for ev in all_events_to_track:
                ev_time = ev.timestamp or datetime.now(timezone.utc)
                if ev_time >= cutoff:
                    ev_keys = self._get_entity_keys(ev)
                    if key in ev_keys and not any(s.event_id == ev.event_id for s in state.events if s.event_id):
                        state.add_event(ev)

            state.prune_older_than(cutoff)

            # Check Sequence 1: Compromise Chain
            # failed login -> successful login -> unusual process -> network connection
            comp_alert = self._check_compromise_chain(key, state.events, event_time)
            if comp_alert:
                alerts.append(comp_alert)

            # Check Sequence 2: Ransomware Sequence
            # process execution -> shadow copy deletion -> file burst / C2
            ransom_alert = self._check_ransomware_sequence(key, state.events, event_time)
            if ransom_alert:
                alerts.append(ransom_alert)

            # Check Sequence 3: Exfiltration Chain
            # mass file query/read -> compression -> outbound network egress
            exfil_alert = self._check_exfiltration_sequence(key, state.events, event_time)
            if exfil_alert:
                alerts.append(exfil_alert)

        return alerts

    def _check_compromise_chain(
        self, entity_key: str, events: List[SecurityEvent], current_time: datetime
    ) -> Optional[Dict[str, Any]]:
        """
        Detects: Failed Login -> Successful Login -> Suspicious Process -> Network/DNS Outbound
        """
        failed_logins = []
        successful_logins = []
        suspicious_processes = []
        network_outbounds = []

        for ev in sorted(events, key=lambda x: x.timestamp or datetime.min.replace(tzinfo=timezone.utc)):
            t = ev.event_type or ""
            p = (ev.process_name or "").lower()
            cmd = (ev.command_line or "").lower()
            raw = ev.raw_event or {}

            # Stage 1: Failed Login
            if t in ["authentication_failed", "logon_failed"] or (ev.source == "windows_security" and raw.get("EventID") == 4625):
                failed_logins.append(ev)

            # Stage 2: Successful Login
            elif t in ["authentication_success", "logon_success"] or (ev.source == "windows_security" and raw.get("EventID") == 4624):
                if failed_logins:  # Must have preceding failure
                    successful_logins.append(ev)

            # Stage 3: Suspicious / Recon Process
            elif t in ["process_creation", "process_spawn", "credential_access"] or p in ["powershell.exe", "cmd.exe", "whoami.exe", "mimikatz.exe"]:
                if any(k in cmd or k in p for k in ["powershell", "mimikatz", "whoami", "certutil", "-enc", "vssadmin"]):
                    if successful_logins:  # Must have preceding success
                        suspicious_processes.append(ev)

            # Stage 4: Outbound Network / DNS Connection
            elif t in ["network_connection", "dns_query", "http_request"] or ev.source in ["palo_alto_fw", "core_dns", "zeek"]:
                if suspicious_processes:  # Must have preceding execution
                    network_outbounds.append(ev)

        # Require all 4 distinct stages in sequence
        if failed_logins and successful_logins and suspicious_processes and network_outbounds:
            earliest = failed_logins[0]
            latest = network_outbounds[-1]
            time_span_min = round(
                abs(((latest.timestamp or current_time) - (earliest.timestamp or current_time)).total_seconds()) / 60,
                1,
            )

            matched_ids = [
                earliest.event_id,
                successful_logins[-1].event_id,
                suspicious_processes[-1].event_id,
                latest.event_id,
            ]
            matched_ids = [i for i in matched_ids if i]

            return {
                "alert_id": str(uuid.uuid4()),
                "title": f"[CRITICAL] Multi-Stage Compromise Chain Detected on {entity_key}",
                "description": (
                    f"Temporal sequence correlation confirmed complete 4-stage intrusion chain on {entity_key} "
                    f"spanning {time_span_min} minutes: Failed Auth ({len(failed_logins)}) -> "
                    f"Successful Logon -> Process Execution ({suspicious_processes[-1].process_name}) -> "
                    f"Outbound C2 Connection."
                ),
                "severity": "CRITICAL",
                "confidence": 95,
                "source": "behavioral_sequence",
                "detection_rule": "BEHAVIORAL_COMPROMISE_CHAIN",
                "source_rule": "BEHAVIORAL_COMPROMISE_CHAIN",
                "entity_id": entity_key,
                "entities": {
                    "users": [latest.user] if latest.user else [earliest.user] if earliest.user else [],
                    "hosts": [latest.host] if latest.host else [earliest.host] if earliest.host else [],
                    "ips": [ip for ip in [latest.source_ip, latest.destination_ip, earliest.source_ip] if ip],
                    "processes": [p.process_name for p in suspicious_processes if p.process_name],
                },
                "evidence": {
                    "sequence_stages": [
                        {"stage": 1, "name": "Authentication Failure", "event_id": earliest.event_id, "timestamp": earliest.timestamp.isoformat() if earliest.timestamp else None},
                        {"stage": 2, "name": "Authentication Success", "event_id": successful_logins[-1].event_id, "timestamp": successful_logins[-1].timestamp.isoformat() if successful_logins[-1].timestamp else None},
                        {"stage": 3, "name": "Process Execution", "event_id": suspicious_processes[-1].event_id, "command": suspicious_processes[-1].command_line, "timestamp": suspicious_processes[-1].timestamp.isoformat() if suspicious_processes[-1].timestamp else None},
                        {"stage": 4, "name": "C2 Network Egress", "event_id": latest.event_id, "dest": latest.destination_ip or latest.domain, "timestamp": latest.timestamp.isoformat() if latest.timestamp else None},
                    ],
                    "matched_event_ids": matched_ids,
                    "time_span_minutes": time_span_min,
                },
                "status": "NEW",
                "timestamp": latest.timestamp or current_time,
            }

        return None

    def _check_ransomware_sequence(
        self, entity_key: str, events: List[SecurityEvent], current_time: datetime
    ) -> Optional[Dict[str, Any]]:
        """
        Detects: Administrative Process Spawn -> Shadow Copy Invalidation -> C2 / High write burst
        """
        vss_event = None
        other_events = []

        for ev in events:
            cmd = (ev.command_line or "").lower()
            if "vssadmin" in cmd and "delete shadows" in cmd:
                vss_event = ev
            elif ev.event_type in ["process_creation", "network_connection"]:
                other_events.append(ev)

        if vss_event and other_events:
            matched_ids = [vss_event.event_id] + [e.event_id for e in other_events[:2] if e.event_id]
            return {
                "alert_id": str(uuid.uuid4()),
                "title": f"[CRITICAL] Ransomware Attack Precursor Sequence on {entity_key}",
                "description": f"Observed Volume Shadow Copy deletion followed/accompanied by suspicious process execution on {entity_key}",
                "severity": "CRITICAL",
                "confidence": 96,
                "source": "behavioral_sequence",
                "detection_rule": "BEHAVIORAL_RANSOMWARE_SEQUENCE",
                "source_rule": "BEHAVIORAL_RANSOMWARE_SEQUENCE",
                "entity_id": entity_key,
                "entities": {
                    "users": [vss_event.user] if vss_event.user else [],
                    "hosts": [vss_event.host] if vss_event.host else [],
                    "ips": [vss_event.source_ip] if vss_event.source_ip else [],
                    "processes": [vss_event.process_name] if vss_event.process_name else [],
                },
                "evidence": {
                    "shadow_copy_event_id": vss_event.event_id,
                    "matched_event_ids": matched_ids,
                    "command_line": vss_event.command_line,
                },
                "status": "NEW",
                "timestamp": vss_event.timestamp or current_time,
            }
        return None

    def _check_exfiltration_sequence(
        self, entity_key: str, events: List[SecurityEvent], current_time: datetime
    ) -> Optional[Dict[str, Any]]:
        """
        Detects: File Discovery/Access -> Outbound Massive Data Transfer
        """
        discovery_event = None
        exfil_event = None

        for ev in events:
            raw = ev.raw_event or {}
            bytes_out = raw.get("bytes_out") or raw.get("BytesSent") or 0
            if ev.event_type in ["file_read", "file_access", "file_download"] or "download" in (ev.action or "").lower():
                discovery_event = ev
            elif (ev.event_type == "network_connection" and bytes_out > 5000000) or (ev.action == "allow" and bytes_out > 5000000):
                exfil_event = ev

        if discovery_event and exfil_event:
            matched_ids = [e.event_id for e in [discovery_event, exfil_event] if e.event_id]
            return {
                "alert_id": str(uuid.uuid4()),
                "title": f"[HIGH] Data Staging & Exfiltration Sequence on {entity_key}",
                "description": f"Entity {entity_key} engaged in high-volume data retrieval followed by large outbound data transfer",
                "severity": "HIGH",
                "confidence": 90,
                "source": "behavioral_sequence",
                "detection_rule": "BEHAVIORAL_EXFILTRATION_SEQUENCE",
                "source_rule": "BEHAVIORAL_EXFILTRATION_SEQUENCE",
                "entity_id": entity_key,
                "entities": {
                    "users": [discovery_event.user] if discovery_event.user else [],
                    "hosts": [discovery_event.host] if discovery_event.host else [],
                    "ips": [exfil_event.destination_ip] if exfil_event.destination_ip else [],
                    "processes": [],
                },
                "evidence": {
                    "discovery_event_id": discovery_event.event_id,
                    "exfil_event_id": exfil_event.event_id,
                    "matched_event_ids": matched_ids,
                },
                "status": "NEW",
                "timestamp": exfil_event.timestamp or current_time,
            }
        return None


behavioral_engine = BehavioralDetectionEngine()
