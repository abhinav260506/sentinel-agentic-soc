from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.schemas.auth import LoginRequest, Token
from app.schemas.user import UserRead
from app.services.auth_service import auth_service
from app.api.deps import get_current_user, get_client_ip
from app.models.user import User
from app.core.security import create_access_token

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login", response_model=Token)
def login(
    request: Request,
    login_data: LoginRequest,
    db: Session = Depends(get_db),
) -> Token:
    """
    Authenticate analyst / user with credentials and return signed JWT Bearer token.
    """
    client_ip = get_client_ip(request)
    return auth_service.authenticate(db, login_data=login_data, client_ip=client_ip)


@router.get("/me", response_model=UserRead)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """
    Retrieve authenticated user profile and assigned SOC roles.
    """
    return current_user


@router.post("/refresh", response_model=Token)
def refresh_token(current_user: User = Depends(get_current_user)) -> Token:
    """
    Issue a refreshed access token for active authenticated sessions.
    """
    role_names = [r.name for r in current_user.roles]
    token_str = create_access_token(subject=str(current_user.id), roles=role_names)
    return Token(
        access_token=token_str,
        token_type="bearer",
        expires_in=60 * 24 * 60,
        roles=role_names,
        username=current_user.username,
    )
