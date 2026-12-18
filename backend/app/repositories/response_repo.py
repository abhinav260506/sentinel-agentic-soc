from typing import List, Optional, Dict, Any
from sqlalchemy.orm import Session
from app.models.response import ResponseAction, ResponsePolicy
from app.repositories.base import BaseRepository


class ResponseActionRepository(BaseRepository[ResponseAction]):
    def __init__(self):
        super().__init__(ResponseAction)

    def get_by_action_id(self, db: Session, action_id: str) -> Optional[ResponseAction]:
        return db.query(ResponseAction).filter(ResponseAction.action_id == action_id.strip()).first()

    def get_by_incident_id(self, db: Session, incident_id: str) -> List[ResponseAction]:
        return (
            db.query(ResponseAction)
            .filter(ResponseAction.incident_id == incident_id.strip())
            .order_by(ResponseAction.created_at.desc())
            .all()
        )

    def get_pending_approval(self, db: Session, skip: int = 0, limit: int = 100) -> List[ResponseAction]:
        return (
            db.query(ResponseAction)
            .filter(ResponseAction.status == "PENDING_APPROVAL")
            .order_by(ResponseAction.created_at.desc())
            .offset(skip)
            .limit(limit)
            .all()
        )

    def list_actions(
        self,
        db: Session,
        status: Optional[str] = None,
        action_type: Optional[str] = None,
        skip: int = 0,
        limit: int = 100,
    ) -> List[ResponseAction]:
        query = db.query(ResponseAction)
        if status:
            query = query.filter(ResponseAction.status == status.upper())
        if action_type:
            query = query.filter(ResponseAction.action_type == action_type.upper())
        return query.order_by(ResponseAction.created_at.desc()).offset(skip).limit(limit).all()

    def get_by_token(self, db: Session, token: str) -> Optional[ResponseAction]:
        if not token:
            return None
        return db.query(ResponseAction).filter(ResponseAction.approval_token == token.strip()).first()


class ResponsePolicyRepository(BaseRepository[ResponsePolicy]):
    def __init__(self):
        super().__init__(ResponsePolicy)

    def get_by_policy_id(self, db: Session, policy_id: str) -> Optional[ResponsePolicy]:
        return db.query(ResponsePolicy).filter(ResponsePolicy.policy_id == policy_id.strip()).first()

    def get_by_action_type(self, db: Session, action_type: str) -> Optional[ResponsePolicy]:
        return (
            db.query(ResponsePolicy)
            .filter(ResponsePolicy.action_type == action_type.upper(), ResponsePolicy.is_enabled == True)
            .first()
        )

    def list_active(self, db: Session) -> List[ResponsePolicy]:
        return db.query(ResponsePolicy).filter(ResponsePolicy.is_enabled == True).all()


response_action_repo = ResponseActionRepository()
response_policy_repo = ResponsePolicyRepository()
