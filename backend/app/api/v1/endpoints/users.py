from typing import List
from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.user import UserCreate, UserUpdate, UserRead
from app.services.user_service import user_service
from app.api.deps import require_roles
from app.core.security import RoleEnum
from app.models.user import User

router = APIRouter(prefix="/users", tags=["User Management"])


@router.get("/", response_model=List[UserRead])
def list_users(
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.ADMIN])),
) -> List[User]:
    """List all registered users (Restricted to ADMIN)."""
    return user_service.list_users(db, skip=skip, limit=limit)


@router.post("/", response_model=UserRead, status_code=status.HTTP_201_CREATED)
def create_user(
    user_in: UserCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.ADMIN])),
) -> User:
    """Create a new user and assign roles (Restricted to ADMIN)."""
    return user_service.create_user(db, user_in=user_in, actor_id=current_user.id)


@router.get("/{user_id}", response_model=UserRead)
def get_user(
    user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.ADMIN])),
) -> User:
    """Retrieve user details by ID (Restricted to ADMIN)."""
    return user_service.get_user_by_id(db, user_id=user_id)


@router.put("/{user_id}", response_model=UserRead)
def update_user(
    user_id: int,
    user_in: UserUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([RoleEnum.ADMIN])),
) -> User:
    """Update user information and role assignments (Restricted to ADMIN)."""
    return user_service.update_user(db, user_id=user_id, user_in=user_in, actor_id=current_user.id)
