"""FastAPI authentication dependencies.

Usage:

    @router.get("/protected")
    async def protected(user: CurrentUser = Depends(require_analyst)):
        ...
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError

from intriqo.auth.tokens import decode_access_token, service_scopes
from intriqo.auth.browser import active_session, cookie_name, require_origin
from intriqo.config import get_settings
from intriqo.db.session import get_db
from intriqo.db.models.user import User
from sqlalchemy.ext.asyncio import AsyncSession

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class CurrentUser:
    """Authenticated user identity extracted from the JWT."""
    user_id: str
    username: str
    role: str


async def _extract_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: AsyncSession = Depends(get_db),
) -> CurrentUser:
    """Validate the Bearer token and return the authenticated user."""
    browser = credentials is None and bool(get_settings().self_hosted_origin)
    token = request.cookies.get(cookie_name()) if browser else (
        credentials.credentials if credentials else None
    )
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": {"code": "MISSING_TOKEN", "message": "Authentication required"}},
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(token, browser=browser)
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": {"code": "INVALID_TOKEN", "message": "Token is invalid or expired"}},
            headers={"WWW-Authenticate": "Bearer"},
        )
    if browser:
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            require_origin(request)
        session = await active_session(db, token)
        if session is None or session.user_id != payload["user_id"]:
            raise HTTPException(401, detail="Browser session has expired or ended")
    if (not isinstance(payload.get("sub"), str) or not payload["sub"].strip()
            or payload.get("role") not in {"ADMIN", "ANALYST", "AGENT"}):
        raise HTTPException(status_code=401, detail={"error": {
            "code": "INVALID_TOKEN", "message": "Token identity and role are required"}})
    if get_settings().app_env == "production":
        account = await db.get(User, payload.get("user_id", ""))
        if (account is None or not account.is_active or account.username != payload["sub"]
                or account.role != payload["role"] or account.auth_version != payload["auth_version"]
                or (account.role != "AGENT" and service_scopes(account.username))
                or (account.role == "AGENT" and (not service_scopes(account.username)
                    or payload["scope"] != service_scopes(account.username)))):
            raise HTTPException(401, detail={"error": {"code": "IDENTITY_REVOKED", "message": "Identity is no longer authorized"}})
    return CurrentUser(
        user_id=payload.get("user_id", ""),
        username=payload["sub"],
        role=payload["role"],
    )


# ── Role-based dependency factories ──────────────────────────────────────────

def _require_role(*allowed_roles: str):
    def dep(user: CurrentUser = Depends(_extract_user)) -> CurrentUser:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": {
                        "code": "FORBIDDEN",
                        "message": f"Role '{user.role}' is not permitted for this action",
                    }
                },
            )
        return user
    return dep


# Convenience dependencies — import these in routers
require_any    = _extract_user                                        # any authenticated user
require_analyst = _require_role("ADMIN", "ANALYST")                  # analysts + admins
require_agent   = _require_role("ADMIN", "ANALYST", "AGENT")         # + agent service accounts
require_agent_only = _require_role("AGENT")                            # claim operation
require_admin   = _require_role("ADMIN")                             # admin only

# Type alias for cleaner function signatures
AuthUser = Annotated[CurrentUser, Depends(require_any)]
AnalystUser = Annotated[CurrentUser, Depends(require_analyst)]
AgentUser = Annotated[CurrentUser, Depends(require_agent)]
AgentOnlyUser = Annotated[CurrentUser, Depends(require_agent_only)]
AdminUser = Annotated[CurrentUser, Depends(require_admin)]
