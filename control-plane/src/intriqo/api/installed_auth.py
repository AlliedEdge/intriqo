"""First-run setup and session endpoints for the installed application."""

import asyncio
import secrets
import uuid
from datetime import datetime, timezone
from hashlib import sha256
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import AfterValidator, BaseModel, EmailStr, Field
from sqlalchemy import delete, exists, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from intriqo.auth import rate_limit, service
from intriqo.auth.browser import active_session, cookie_name, require_origin
from intriqo.auth.dependencies import AuthUser
from intriqo.auth.passwords import hash_password
from intriqo.auth.tokens import decode_access_token, service_scopes
from intriqo.config import get_settings
from intriqo.db.models.audit_log import AuditLog
from intriqo.db.models.auth_token import AuthToken, AuthTokenType
from intriqo.db.models.user import User
from intriqo.db.session import get_db
from intriqo.schemas.auth import LoginRequest, _bcrypt_password
from intriqo.services.audit_service import record_required

router = APIRouter(prefix="/api/v1/installed", tags=["installed"])
_bootstrap_limit = rate_limit.SlidingWindowLimiter(limit=8, window_seconds=60)
_bootstrap_action = "ADMIN_BOOTSTRAPPED"
Database = Annotated[AsyncSession, Depends(get_db)]


class SetupRequest(BaseModel):
    setup_code: str = Field(min_length=1, max_length=128)
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]+$")
    email: EmailStr
    password: Annotated[str, Field(min_length=14, max_length=72), AfterValidator(_bcrypt_password)]

    model_config = {"extra": "forbid"}


async def _initialized(db: AsyncSession) -> bool:
    return bool(await db.scalar(select(or_(
        exists().where(User.role == "ADMIN"),
        exists().where(AuditLog.action == _bootstrap_action),
    ))))


@router.get("/setup")
async def setup_status(db: Database) -> dict[str, bool]:
    return {"setup_required": not await _initialized(db)}


@router.post("/setup", status_code=201)
async def setup(payload: SetupRequest, request: Request, db: Database) -> dict[str, str]:
    require_origin(request)
    configured = get_settings().setup_token
    if await _initialized(db):
        raise HTTPException(409, detail="Administrator setup is already complete")
    rate_limit.enforce(_bootstrap_limit, rate_limit.client_key(request.client.host if request.client else None))
    if configured is None or not secrets.compare_digest(
        payload.setup_code.encode(), configured.get_secret_value().encode()
    ):
        raise HTTPException(403, detail="The setup code is invalid")
    if service_scopes(payload.username):
        raise HTTPException(409, detail="The username is reserved for a service")
    password_hash = await asyncio.to_thread(hash_password, payload.password)
    # Serialize setup across processes, including when no user rows exist yet.
    await db.execute(text("SELECT pg_advisory_xact_lock(7413035581041061)"))
    if await _initialized(db):
        raise HTTPException(409, detail="Administrator setup is already complete")
    user = User(
        id=str(uuid.uuid4()),
        username=payload.username,
        email=str(payload.email).lower(),
        hashed_password=password_hash,
        role="ADMIN",
        is_active=True,
        email_verified_at=datetime.now(timezone.utc),
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError:
        raise HTTPException(409, detail="The username or email is already in use") from None
    await record_required(db, actor=user.username, action=_bootstrap_action,
                          resource_type="user", resource_id=user.id)
    await db.commit()
    return {"username": user.username}


@router.post("/session")
async def login(payload: LoginRequest, request: Request, response: Response, db: Database):
    require_origin(request)
    peer = request.client.host if request.client else None
    rate_limit.enforce(rate_limit._installed_login_peer, rate_limit.client_key(peer))
    rate_limit.enforce(rate_limit._login, rate_limit.client_key(peer, payload.username))
    # Lock the account before password verification so concurrent sign-ins and
    # credential changes cannot leave multiple active browser sessions.
    await db.execute(select(User.id).where(User.username == payload.username).with_for_update())
    token = (await service.login(db, payload, browser=True)).access_token
    claims = decode_access_token(token, browser=True)
    now = datetime.now(timezone.utc)
    expiry = datetime.fromtimestamp(claims["exp"], timezone.utc)
    await db.execute(delete(AuthToken).where(
        AuthToken.user_id == claims["user_id"],
        AuthToken.token_type == AuthTokenType.BROWSER_SESSION,
    ))
    db.add(AuthToken(
        id=str(uuid.uuid4()), user_id=claims["user_id"],
        token_hash=sha256(token.encode()).hexdigest(),
        token_type=AuthTokenType.BROWSER_SESSION, created_at=now, expires_at=expiry,
    ))
    await db.commit()
    name = cookie_name()
    response.set_cookie(name, token, max_age=int((expiry - now).total_seconds()),
                        secure=name.startswith("__Host-"), httponly=True, samesite="strict")
    return {"user_id": claims["user_id"], "username": claims["sub"], "role": claims["role"]}


@router.delete("/session", status_code=204)
async def logout(request: Request, response: Response, db: Database) -> None:
    require_origin(request)
    name = cookie_name()
    token = request.cookies.get(name)
    if token and (session := await active_session(db, token)):
        await db.delete(session)
        await db.commit()
    response.delete_cookie(name, secure=name.startswith("__Host-"), httponly=True, samesite="strict")


@router.get("/transport", status_code=204)
async def transport(user: AuthUser) -> Response:
    settings = get_settings()
    if user.role != "AGENT" or user.username not in settings.event_ingestion_actors:
        raise HTTPException(403)
    return Response(status_code=204)


@router.get("/readiness")
async def readiness(user: AuthUser):
    from intriqo.api.readiness import check_readiness, operational_signals
    from intriqo.api.runtime_health import monitoring

    checks = await check_readiness()
    api_ready = all(value == "ok" for value in checks.values())
    runtime = monitoring(api_ready)
    ready = runtime["status"] == "ready" or (runtime["status"] == "unmonitored" and api_ready)
    return {
        "status": "ready" if ready else "not_ready",
        "monitoring": runtime,
        "service": "intriqo-control-plane", "version": "0.1.0",
        "checks": checks, "signals": operational_signals(),
    }
