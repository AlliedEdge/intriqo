"""Same-origin, revocable sessions for the installed console."""

from datetime import datetime, timezone
from hashlib import sha256

from fastapi import HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.config import get_settings
from intriqo.db.models.auth_token import AuthToken, AuthTokenType
from intriqo.repositories.auth_tokens import AuthTokenRepository


def cookie_name() -> str:
    origin = get_settings().self_hosted_origin or ""
    prefix = "__Host-" if origin.startswith("https://") else ""
    namespace = sha256(origin.encode()).hexdigest()[:24]
    return f"{prefix}intriqo-session-{namespace}"


def require_origin(request: Request) -> None:
    origin = get_settings().self_hosted_origin
    if not origin or request.headers.get("origin") != origin:
        raise HTTPException(403, detail="A same-origin request is required")


async def active_session(db: AsyncSession, token: str) -> AuthToken | None:
    return await AuthTokenRepository(db).get_active(
        sha256(token.encode()).hexdigest(),
        AuthTokenType.BROWSER_SESSION,
        datetime.now(timezone.utc),
    )
