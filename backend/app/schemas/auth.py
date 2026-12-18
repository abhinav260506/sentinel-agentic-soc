from pydantic import BaseModel, Field
from typing import List, Optional


class LoginRequest(BaseModel):
    username: str = Field(..., description="Username or email address")
    password: str = Field(..., min_length=6, description="User password")


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    roles: List[str]
    username: str


class TokenPayload(BaseModel):
    sub: Optional[str] = None
    roles: List[str] = []
