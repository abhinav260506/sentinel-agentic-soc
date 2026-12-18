from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Union, List
from enum import Enum
from jose import jwt, JWTError
from passlib.context import CryptContext
from .config import settings

# Password hashing context with bcrypt
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class RoleEnum(str, Enum):
    SOC_ANALYST = "SOC_ANALYST"
    SOC_MANAGER = "SOC_MANAGER"
    SECURITY_ENGINEER = "SECURITY_ENGINEER"
    ADMIN = "ADMIN"
    AUDITOR = "AUDITOR"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against a salted bcrypt hash."""
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """Generate salted bcrypt hash for a password."""
    return pwd_context.hash(password)


def create_access_token(
    subject: Union[str, Any],
    roles: List[str],
    expires_delta: Optional[timedelta] = None
) -> str:
    """Create a signed JWT access token containing subject identity and roles."""
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode = {
        "sub": str(subject),
        "roles": roles,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    encoded_jwt = jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> Optional[dict]:
    """Decode and validate a JWT access token signature and expiration."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except JWTError:
        return None
