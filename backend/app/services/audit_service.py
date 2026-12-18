from typing import Optional, Dict, Any
from sqlalchemy.orm import Session
from app.repositories.audit_repo import audit_repo
from app.models.audit import AuditLog
from app.core.logging import correlation_id_ctx, get_logger

logger = get_logger(__name__)


class AuditService:
    @staticmethod
    def log_action(
        db: Session,
        *,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
        user_id: Optional[int] = None,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditLog:
        request_id = correlation_id_ctx.get() or "system"
        audit_entry = AuditLog(
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            user_id=user_id,
            request_id=request_id,
            ip_address=ip_address,
            details=details or {},
        )
        db.add(audit_entry)
        db.commit()
        db.refresh(audit_entry)
        logger.info(f"AUDIT: action={action} resource={resource_type}:{resource_id} user_id={user_id}")
        return audit_entry


audit_service = AuditService()
