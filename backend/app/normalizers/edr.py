from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class EDRNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "crowdstrike_edr"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        if raw.get("source") in ["crowdstrike_edr", "edr", "defender_atp", "sentinelone", "carbonblack"]:
            return True
        if "aid" in raw or "agent_id" in raw or "TargetProcessId" in raw or "CommandLine" in raw and "Image" in raw:
            return True
        if "event_simpleName" in raw or "FileName" in raw and "SHA256" in raw:
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("timestamp") or raw.get("event_timestamp") or datetime.now(timezone.utc)
        host = raw.get("ComputerName") or raw.get("host") or raw.get("device_name") or raw.get("aid")
        user = raw.get("UserName") or raw.get("user") or raw.get("UserPrincipalName")
        
        proc = raw.get("process_name") or raw.get("ImageFileName") or raw.get("FileName") or raw.get("process")
        cmd = raw.get("command_line") or raw.get("CommandLine") or raw.get("cmdline")
        parent = raw.get("parent_process") or raw.get("ParentBaseFileName") or raw.get("ParentProcessName")
        pid = raw.get("process_id") or raw.get("TargetProcessId") or raw.get("ProcessId")
        try:
            pid = int(pid) if pid is not None else None
        except (ValueError, TypeError):
            pid = None

        file_hash = raw.get("file_hash") or raw.get("SHA256HashData") or raw.get("SHA256") or raw.get("MD5")
        file_path = raw.get("file_path") or raw.get("FilePath") or raw.get("FolderPath")

        event_simple = raw.get("event_simpleName", "").lower()
        event_type = raw.get("event_type", "process_creation")
        severity = raw.get("severity", "MEDIUM")
        action = raw.get("action", "EXECUTED")

        if "credential" in str(proc).lower() or "mimikatz" in str(cmd).lower() or "lsass" in str(raw.get("target_process", "")).lower():
            event_type = "credential_access"
            severity = "CRITICAL"
            action = "INJECTED_MEMORY"
        elif "powershell" in str(proc).lower() and ("-enc" in str(cmd).lower() or "hidden" in str(cmd).lower()):
            event_type = "suspicious_process_execution"
            severity = "HIGH"
        elif "filecreate" in event_simple:
            event_type = "file_creation"
            action = "FILE_WRITTEN"

        return SecurityEventCreate(
            event_id=str(raw.get("event_id")) if raw.get("event_id") and isinstance(raw.get("event_id"), str) else None,
            timestamp=timestamp,
            event_type=event_type,
            source=raw.get("source") or self.source_name,
            severity=severity,
            host=host,
            user=user,
            process_name=proc,
            process_id=pid,
            parent_process=parent,
            command_line=cmd,
            file_hash=file_hash,
            file_path=file_path,
            action=action,
            status="SUCCESS",
            raw_event=raw,
            metadata={"agent_id": raw.get("aid", raw.get("agent_id")), "integrity_level": raw.get("integrity_level")},
            trust_level=trust_level,
        )
