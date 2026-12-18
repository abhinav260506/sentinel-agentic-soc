from typing import Dict, Any, Optional
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class WindowsEventNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "windows_security"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        # Check for typical Windows Event Log indicators
        if raw.get("source") in ["windows_security", "winevent", "windows_event_log"]:
            return True
        if "EventID" in raw or "event_id_code" in raw or "EventId" in raw or "event_id" in raw and isinstance(raw.get("event_id"), int):
            return True
        if "Channel" in raw and "Security" in str(raw.get("Channel")):
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        event_code = raw.get("EventID") or raw.get("event_id_code") or raw.get("EventId") or raw.get("event_id")
        try:
            event_code = int(event_code) if event_code is not None else None
        except (ValueError, TypeError):
            event_code = None

        timestamp = raw.get("TimeCreated") or raw.get("timestamp") or datetime.now(timezone.utc)
        host = raw.get("Computer") or raw.get("host") or raw.get("ComputerName")
        user = raw.get("TargetUserName") or raw.get("user") or raw.get("AccountName") or raw.get("SubjectUserName")
        ip = raw.get("IpAddress") or raw.get("source_ip") or raw.get("WorkstationName")

        event_type = "windows_event"
        severity = "INFORMATIONAL"
        action = "LOGGED"
        status = "SUCCESS"
        process_name = None
        command_line = None
        parent_process = None

        if event_code == 4625:
            event_type = "authentication_failed"
            severity = "MEDIUM"
            action = "FAILED_LOGIN"
            status = "FAILURE"
        elif event_code == 4624:
            event_type = "authentication_success"
            severity = "LOW"
            action = "LOGGED_IN"
            status = "SUCCESS"
        elif event_code == 4688:
            event_type = "process_creation"
            severity = "LOW"
            action = "EXECUTED"
            process_name = raw.get("NewProcessName") or raw.get("process_name")
            parent_process = raw.get("ParentProcessName") or raw.get("parent_process")
            command_line = raw.get("CommandLine") or raw.get("command_line")
        elif event_code == 4672:
            event_type = "privilege_escalation"
            severity = "MEDIUM"
            action = "ASSIGNED_PRIVILEGES"
        elif event_code == 7045:
            event_type = "service_installation"
            severity = "HIGH"
            action = "SERVICE_CREATED"

        return SecurityEventCreate(
            event_id=str(raw.get("event_id")) if raw.get("event_id") and isinstance(raw.get("event_id"), str) else None,
            timestamp=timestamp,
            event_type=event_type,
            source=self.source_name,
            severity=severity,
            host=host,
            user=user,
            source_ip=ip,
            process_name=process_name,
            parent_process=parent_process,
            command_line=command_line,
            action=action,
            status=status,
            raw_event=raw,
            metadata={"event_code": event_code, "channel": raw.get("Channel", "Security")},
            trust_level=trust_level,
        )
