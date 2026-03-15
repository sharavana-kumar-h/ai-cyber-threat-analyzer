from __future__ import annotations

from fastapi import Header, HTTPException
from typing import Annotated
import jwt

from .config import settings
from .models import AnalystLoginRequest, AnalystUser, AnalystUserCreate, AuthSessionResponse, UserRole
from .repository import ThreatAnalysisRepository
from .security import create_access_token, decode_access_token, hash_password, verify_password


repository = ThreatAnalysisRepository()


def require_api_token(x_api_token: str | None = Header(default=None)) -> None:
    if not settings.api_token:
        return
    if x_api_token != settings.api_token:
        raise HTTPException(status_code=401, detail="Invalid or missing API token.")


def register_user(payload: AnalystUserCreate) -> AuthSessionResponse:
    existing = repository.get_user_by_username(payload.username)
    if existing is not None:
        raise HTTPException(status_code=409, detail="Username already exists.")

    user = repository.create_user(
        username=payload.username,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role=UserRole.analyst,
    )
    token = create_access_token(user)
    return AuthSessionResponse(token=token, user=user)


def login_user(payload: AnalystLoginRequest) -> AuthSessionResponse:
    user_row = repository.get_user_by_username(payload.username)
    if user_row is None or not verify_password(payload.password, str(user_row["password_hash"])):
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    user = AnalystUser.model_validate(
        {
            "user_id": user_row["user_id"],
            "username": user_row["username"],
            "full_name": user_row["full_name"],
            "role": user_row["role"],
            "created_at": user_row["created_at"],
        }
    )
    token = create_access_token(user)
    return AuthSessionResponse(token=token, user=user)


def get_current_user(
    authorization: Annotated[str | None, Header()] = None,
    x_api_token: Annotated[str | None, Header()] = None,
) -> AnalystUser | None:
    if settings.api_token and x_api_token == settings.api_token:
        return None

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", maxsplit=1)[1]
        try:
            payload = decode_access_token(token)
        except jwt.InvalidTokenError as exc:
            raise HTTPException(status_code=401, detail="Invalid or expired token.") from exc
        jti = str(payload.get("jti", ""))
        if jti and repository.is_token_revoked(jti):
            raise HTTPException(status_code=401, detail="Token has been revoked.")
        user_id = int(payload["sub"])
        return repository.get_user_by_id(user_id)

    if settings.require_auth:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return None


def require_authenticated_user(
    authorization: Annotated[str | None, Header()] = None,
    x_api_token: Annotated[str | None, Header()] = None,
) -> AnalystUser:
    if settings.api_token and x_api_token == settings.api_token:
        return AnalystUser(
            user_id=0,
            username="api-token",
            full_name="API Token User",
            role=UserRole.admin,
            created_at="",
        )
    user = get_current_user(authorization=authorization, x_api_token=x_api_token)
    if user is None:
        raise HTTPException(status_code=401, detail="A signed-in analyst account is required.")
    return user


def require_admin_user(
    authorization: Annotated[str | None, Header()] = None,
    x_api_token: Annotated[str | None, Header()] = None,
) -> AnalystUser:
    user = require_authenticated_user(authorization=authorization, x_api_token=x_api_token)
    if user.role != UserRole.admin:
        raise HTTPException(status_code=403, detail="Admin access is required.")
    return user


def logout_user(
    authorization: Annotated[str | None, Header()] = None,
    x_api_token: Annotated[str | None, Header()] = None,
) -> None:
    if settings.api_token and x_api_token == settings.api_token:
        return
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", maxsplit=1)[1]
        try:
            payload = decode_access_token(token)
        except jwt.InvalidTokenError:
            return
        jti = str(payload.get("jti", ""))
        if jti:
            repository.revoke_token(jti)
