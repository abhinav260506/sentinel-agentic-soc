from typing import Dict, Any
from datetime import datetime, timezone
from app.normalizers.base import BaseNormalizer
from app.schemas.event import SecurityEventCreate, TrustLevelEnum


class IAMNormalizer(BaseNormalizer):
    @property
    def source_name(self) -> str:
        return "okta_iam"

    def can_normalize(self, raw: Dict[str, Any]) -> bool:
        if raw.get("source") in ["okta_iam", "okta", "azure_ad", "entra_id", "ping_identity", "iam"]:
            return True
        if "eventType" in raw or "actor" in raw or "authenticationContext" in raw:
            return True
        return False

    def normalize(self, raw: Dict[str, Any], trust_level: TrustLevelEnum) -> SecurityEventCreate:
        timestamp = raw.get("timestamp") or raw.get("published") or datetime.now(timezone.utc)
        
        # Extract actor/user
        actor_data = raw.get("actor", {})
        user = raw.get("user") or (actor_data.get("alternateId") if isinstance(actor_data, dict) else str(actor_data))
        
        # Client network
        client_data = raw.get("client", {})
        ip = raw.get("source_ip") or (client_data.get("ipAddress") if isinstance(client_data, dict) else raw.get("ipAddress"))

        outcome = raw.get("outcome", {})
        result = raw.get("status") or (outcome.get("result") if isinstance(outcome, dict) else "SUCCESS")
        
        event_raw_type = str(raw.get("eventType") or raw.get("event_type", "user.authentication.sso")).lower()
        
        if "fail" in str(result).lower() or "denied" in str(result).lower():
            event_type = "authentication_failed"
            severity = "MEDIUM"
            action = "FAILED_LOGIN"
            status = "FAILURE"
        elif "privilege" in event_raw_type or "admin" in event_raw_type:
            event_type = "privilege_grant"
            severity = "HIGH"
            action = "ROLE_ASSIGNED"
            status = "SUCCESS"
        else:
            event_type = "authentication_success"
            severity = "INFORMATIONAL"
            action = "LOGGED_IN"
            status = "SUCCESS"

        return SecurityEventCreate(
            event_id=str(raw.get("event_id")) if raw.get("event_id") and isinstance(raw.get("event_id"), str) else None,
            timestamp=timestamp,
            event_type=event_type,
            source=raw.get("source") or self.source_name,
            severity=severity,
            user=user,
            source_ip=ip,
            action=action,
            status=status,
            raw_event=raw,
            metadata={"raw_event_type": event_raw_type, "outcome": result},
            trust_level=trust_level,
        )
