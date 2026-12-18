from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.audit import AuditLogRead, AuditFilter
from app.repositories.audit_repo import audit_repo
from app.api.deps import require_roles
from app.core.security import RoleEnum
from app.models.user import User

router = APIRouter(prefix="/audit", tags=["Audit Trail"])


@router.get("/", response_model=List[AuditLogRead])
def list_audit_logs(
    user_id: Optional[int] = Query(None, description="Filter by user ID"),
    action: Optional[str] = Query(None, description="Filter by action code"),
    resource_type: Optional[str] = Query(None, description="Filter by target resource"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: User = Depends(
        require_roles([RoleEnum.AUDITOR, RoleEnum.ADMIN, RoleEnum.SOC_MANAGER])
    ),
) -> List[AuditLogRead]:
    """
    Retrieve immutable audit log records.
    Restricted to AUDITOR, ADMIN, and SOC_MANAGER.
    """
    filter_params = AuditFilter(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        limit=limit,
        offset=offset,
    )
    return audit_repo.filter_logs(db, filter_params=filter_params)
