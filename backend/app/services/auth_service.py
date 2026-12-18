from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.repositories.user_repo import user_repo
from app.core.security import verify_password, create_access_token
from app.core.exceptions import AuthenticationFailedException
from app.schemas.auth import LoginRequest, Token
from app.services.audit_service import audit_service


class AuthService:
    @staticmethod
    def authenticate(db: Session, login_data: LoginRequest, client_ip: str = "unknown") -> Token:
        user = user_repo.get_by_username_or_email(db, login_data.username)
        if not user or not verify_password(login_data.password, user.hashed_password):
            audit_service.log_action(
                db,
                action="AUTH_FAILURE",
                resource_type="auth",
                resource_id=login_data.username,
                ip_address=client_ip,
                details={"reason": "Invalid username or password"},
            )
            raise AuthenticationFailedException("Invalid username or password")

        if not user.is_active:
            audit_service.log_action(
                db,
                action="AUTH_LOCKED",
                resource_type="auth",
                resource_id=login_data.username,
                user_id=user.id,
                ip_address=client_ip,
                details={"reason": "Account is deactivated"},
            )
            raise AuthenticationFailedException("User account is deactivated")

        # Update last login
        user.last_login = datetime.now(timezone.utc)
        db.commit()

        role_names = [r.name for r in user.roles]
        token_str = create_access_token(subject=str(user.id), roles=role_names)

        audit_service.log_action(
            db,
            action="AUTH_SUCCESS",
            resource_type="auth",
            resource_id=str(user.id),
            user_id=user.id,
            ip_address=client_ip,
            details={"roles": role_names},
        )

        return Token(
            access_token=token_str,
            token_type="bearer",
            expires_in=60 * 24 * 60,
            roles=role_names,
            username=user.username,
        )


auth_service = AuthService()
