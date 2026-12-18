from typing import Generator, List, Optional
from fastapi import Depends, Request
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from app.db.session import get_db
from app.core.security import decode_access_token, RoleEnum
from app.core.exceptions import AuthenticationFailedException, PermissionDeniedException
from app.repositories.user_repo import user_repo
from app.models.user import User

# OAuth2 scheme for Bearer token extraction
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")


def get_current_user(
    db: Session = Depends(get_db),
    token: str = Depends(oauth2_scheme),
) -> User:
    """
    Validate incoming Bearer JWT and return authenticated User model.
    """
    payload = decode_access_token(token)
    if not payload:
        raise AuthenticationFailedException("Invalid authentication credentials")

    user_id_str: Optional[str] = payload.get("sub")
    if not user_id_str:
        raise AuthenticationFailedException("Token missing subject claim")

    try:
        user_id = int(user_id_str)
    except ValueError:
        raise AuthenticationFailedException("Invalid user identifier in token")

    user = user_repo.get(db, user_id)
    if not user:
        raise AuthenticationFailedException("User does not exist")
    if not user.is_active:
        raise AuthenticationFailedException("User account has been deactivated")

    return user


def require_roles(allowed_roles: List[RoleEnum]):
    """
    RBAC dependency factory. Ensures the current user holds at least one of the required roles.
    """
    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        user_role_names = {r.name for r in current_user.roles}
        allowed_role_names = {r.value for r in allowed_roles}

        # ADMIN possesses superuser privileges across all endpoints
        if RoleEnum.ADMIN.value in user_role_names:
            return current_user

        if not user_role_names.intersection(allowed_role_names):
            raise PermissionDeniedException(
                f"Access denied. Requires one of: {[r.value for r in allowed_roles]}"
            )
        return current_user

    return role_checker


def get_client_ip(request: Request) -> str:
    """Extract client IP accounting for reverse proxies."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"
