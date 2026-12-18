from typing import List, Optional
from sqlalchemy.orm import Session
from app.models.audit import AuditLog
from app.repositories.base import BaseRepository
from app.schemas.audit import AuditFilter


class AuditRepository(BaseRepository[AuditLog]):
    def __init__(self):
        super().__init__(AuditLog)

    def filter_logs(self, db: Session, *, filter_params: AuditFilter) -> List[AuditLog]:
        query = db.query(AuditLog)
        if filter_params.user_id is not None:
            query = query.filter(AuditLog.user_id == filter_params.user_id)
        if filter_params.action:
            query = query.filter(AuditLog.action == filter_params.action)
        if filter_params.resource_type:
            query = query.filter(AuditLog.resource_type == filter_params.resource_type)
        return query.order_by(AuditLog.timestamp.desc()).offset(filter_params.offset).limit(filter_params.limit).all()


audit_repo = AuditRepository()
