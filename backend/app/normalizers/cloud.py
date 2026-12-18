from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class CloudTrailNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "aws_cloudtrail"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        if raw.get("source") in ["aws_cloudtrail", "cloudtrail", "gcp_audit", "azure_activity", "cloud"]:
            return True
        if "eventName" in raw and "eventSource" in raw:
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("eventTime") or raw.get("timestamp") or datetime.now(timezone.utc)
        event_name = raw.get("eventName", "CloudAction")
        event_source = raw.get("eventSource", "aws.service")

        user_ident = raw.get("userIdentity", {})
        user = raw.get("user")
        if not user and isinstance(user_ident, dict):
            user = user_ident.get("userName") or user_ident.get("principalId") or user_ident.get("arn")

        src_ip = raw.get("sourceIPAddress") or raw.get("source_ip")
        
        severity = "LOW"
        event_type = "cloud_activity"
        action = "API_CALL"

        if event_name in ["CreateAccessKey", "AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy"]:
            event_type = "cloud_privilege_escalation"
            severity = "HIGH"
            action = "CREDENTIAL_CREATED"
        elif event_name in ["StopLogging", "DeleteTrail", "UpdateTrail"]:
            event_type = "defense_evasion"
            severity = "CRITICAL"
            action = "LOGGING_DISABLED"
        elif event_name == "ConsoleLogin":
            event_type = "cloud_console_login"
            status_raw = raw.get("responseElements", {}).get("ConsoleLogin") if isinstance(raw.get("responseElements"), dict) else "Success"
            if status_raw != "Success":
                event_type = "authentication_failed"
                severity = "MEDIUM"
                action = "FAILED_LOGIN"

        return SecurityEventCreate(
            event_id=str(raw.get("eventID", raw.get("event_id"))),
            timestamp=timestamp,
            event_type=event_type,
            source=raw.get("source") or self.source_name,
            severity=severity,
            user=user,
            source_ip=src_ip,
            action=action,
            status="SUCCESS",
            raw_event=raw,
            metadata={"eventName": event_name, "eventSource": event_source, "awsRegion": raw.get("awsRegion")},
            trust_level=trust_level,
        )
