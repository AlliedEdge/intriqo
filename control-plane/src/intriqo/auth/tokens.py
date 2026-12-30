"""Fixed-algorithm, purpose-bound access tokens. Production has no legacy fallback."""

from __future__ import annotations

import time
import uuid
from typing import Any

from jose import JWTError, jwt

from intriqo.config import get_settings


def service_scopes(subject: str) -> list[str]:
    from intriqo.auth.agent_scope import worker_task_types

    scopes = list(worker_task_types(subject))
    if subject in get_settings().event_ingestion_actors:
        scopes.append("EVENT_INGESTION")
    return sorted(scopes)


def create_access_token(
    subject: str, role: str, extra: dict[str, Any] | None = None, *, browser: bool = False
) -> str:
    settings = get_settings()
    now = int(time.time())
    service = role == "AGENT"
    if browser and service:
        raise ValueError("Service identities cannot create browser sessions")
    lifetime = (
        settings.service_token_expire_minutes
        if service
        else settings.jwt_access_token_expire_minutes
    )
    payload = dict(
        sub=subject,
        role=role,
        iat=now,
        nbf=now,
        exp=now + lifetime * 60,
        iss=settings.jwt_issuer,
        aud=settings.jwt_audience,
        jti=str(uuid.uuid4()),
        purpose="browser_session" if browser else "service_access" if service else "human_access",
        scope=service_scopes(subject) if service else ["human"],
        auth_version=0,
    )
    if extra:
        if set(extra) - {"user_id", "auth_version"}:
            raise ValueError("Reserved token claims cannot be overridden")
        payload.update(extra)
    return jwt.encode(payload, settings.jwt_secret_key, algorithm="HS256")


def _decode_access_token(token: str, *, browser: bool = False) -> dict[str, Any]:
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.jwt_secret_key,
        algorithms=["HS256"],
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        options={
            "require_exp": True,
            "require_iat": True,
            "require_nbf": True,
            "require_sub": True,
            "require_iss": True,
            "require_aud": True,
            "require_jti": True,
        },
    )
    now = int(time.time())
    role = payload.get("role")
    service = role == "AGENT"
    maximum = (
        settings.service_token_expire_minutes
        if service
        else settings.jwt_access_token_expire_minutes
    )
    if (
        not isinstance(role, str)
        or role not in {"ADMIN", "ANALYST", "AGENT"}
        or not isinstance(payload.get("sub"), str)
        or not 1 <= len(payload["sub"]) <= 128
        or payload["sub"].strip() != payload["sub"]
        or any(ord(c) < 32 or ord(c) == 127 for c in payload["sub"])
        or not isinstance(payload.get("jti"), str)
        or not 1 <= len(payload["jti"]) <= 128
        or any(type(payload.get(k)) is not int for k in ("iat", "nbf", "exp", "auth_version"))
        or payload["auth_version"] < 0
        or payload["exp"] <= now
        or payload["iat"] > now
        or payload["nbf"] < payload["iat"]
        or not 0 < payload["exp"] - payload["iat"] <= maximum * 60
        or (browser and service)
        or payload.get("purpose") != (
            "browser_session" if browser else "service_access" if service else "human_access"
        )
        or payload.get("aud") != settings.jwt_audience
        or not isinstance(payload.get("scope"), list)
        or any(not isinstance(x, str) for x in payload["scope"])
        or (not service and payload["scope"] != ["human"])
    ):
        raise JWTError("Invalid access claims")
    if settings.app_env == "production" and (
        not isinstance(payload.get("user_id"), str) or not payload["user_id"]
    ):
        raise JWTError("Identity binding required")
    return payload


def decode_access_token(token: str, *, browser: bool = False) -> dict[str, Any]:
    try:
        return _decode_access_token(token, browser=browser)
    except (TypeError, ValueError, KeyError, OverflowError):
        raise JWTError("Malformed access claims") from None
