from typing import Optional, List
from sqlalchemy.orm import Session
from app.models.user import User, Role
from app.repositories.base import BaseRepository
from app.core.security import get_password_hash
from app.schemas.user import UserCreate, UserUpdate


class UserRepository(BaseRepository[User]):
    def __init__(self):
        super().__init__(User)

    def get_by_email(self, db: Session, email: str) -> Optional[User]:
        return db.query(User).filter(User.email == email).first()

    def get_by_username(self, db: Session, username: str) -> Optional[User]:
        return db.query(User).filter(User.username == username).first()

    def get_by_username_or_email(self, db: Session, identifier: str) -> Optional[User]:
        return db.query(User).filter(
            (User.username == identifier) | (User.email == identifier)
        ).first()

    def create_user_with_roles(self, db: Session, *, user_in: UserCreate) -> User:
        db_roles = db.query(Role).filter(Role.name.in_(user_in.roles)).all()
        db_user = User(
            email=user_in.email,
            username=user_in.username,
            full_name=user_in.full_name,
            hashed_password=get_password_hash(user_in.password),
            is_active=user_in.is_active,
            roles=db_roles,
        )
        db.add(db_user)
        db.commit()
        db.refresh(db_user)
        return db_user

    def update_user(self, db: Session, *, db_user: User, user_in: UserUpdate) -> User:
        update_data = user_in.model_dump(exclude_unset=True)
        if "password" in update_data and update_data["password"]:
            db_user.hashed_password = get_password_hash(update_data.pop("password"))
        if "roles" in update_data and update_data["roles"] is not None:
            roles = db.query(Role).filter(Role.name.in_(update_data.pop("roles"))).all()
            db_user.roles = roles
        for field, value in update_data.items():
            setattr(db_user, field, value)
        db.add(db_user)
        db.commit()
        db.refresh(db_user)
        return db_user


user_repo = UserRepository()
