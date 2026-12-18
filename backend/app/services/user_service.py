from typing import List, Optional
from sqlalchemy.orm import Session
from app.repositories.user_repo import user_repo
from app.models.user import User
from app.schemas.user import UserCreate, UserUpdate
from app.core.exceptions import EntityNotFoundException, ValidationException
from app.services.audit_service import audit_service


class UserService:
    @staticmethod
    def create_user(db: Session, user_in: UserCreate, actor_id: Optional[int] = None) -> User:
        if user_repo.get_by_email(db, user_in.email):
            raise ValidationException(f"User with email '{user_in.email}' already exists")
        if user_repo.get_by_username(db, user_in.username):
            raise ValidationException(f"User with username '{user_in.username}' already exists")

        user = user_repo.create_user_with_roles(db, user_in=user_in)
        audit_service.log_action(
            db,
            action="USER_CREATED",
            resource_type="user",
            resource_id=str(user.id),
            user_id=actor_id,
            details={"username": user.username, "roles": [r.name for r in user.roles]},
        )
        return user

    @staticmethod
    def get_user_by_id(db: Session, user_id: int) -> User:
        user = user_repo.get(db, user_id)
        if not user:
            raise EntityNotFoundException("User", user_id)
        return user

    @staticmethod
    def list_users(db: Session, skip: int = 0, limit: int = 100) -> List[User]:
        return user_repo.get_multi(db, skip=skip, limit=limit)

    @staticmethod
    def update_user(db: Session, user_id: int, user_in: UserUpdate, actor_id: Optional[int] = None) -> User:
        user = UserService.get_user_by_id(db, user_id)
        updated_user = user_repo.update_user(db, db_user=user, user_in=user_in)
        audit_service.log_action(
            db,
            action="USER_UPDATED",
            resource_type="user",
            resource_id=str(user.id),
            user_id=actor_id,
            details=user_in.model_dump(exclude_unset=True, exclude={"password"}),
        )
        return updated_user


user_service = UserService()
