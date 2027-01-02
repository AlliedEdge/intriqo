"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager, suppress
from typing import Any

from anyio import fail_after
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from intriqo.config import get_settings

logger = logging.getLogger("intriqo.api")


async def _database_status() -> str:
    """Return the current PostgreSQL dependency state."""
    try:
        from sqlalchemy import text

        from intriqo.db.session import get_engine

        engine = get_engine()
        with fail_after(3):
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
    except Exception:
        return "error"
    return "ok"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan — startup and shutdown."""
    settings = get_settings()
    settings.security_contract()
    logger.info("Intriqo Control Plane starting up (env=%s)", settings.app_env)
    from intriqo.services.workflow_service import run_reconciler
    # Always recover already admitted workflows, even when new admission is off.
    if settings.app_env == "production":
        from intriqo.services.workflow_service import sweep
        from intriqo.api.readiness import check_readiness
        try:
            await asyncio.wait_for(sweep(), timeout=10)
        except Exception:
            raise RuntimeError("Production database initialization failed") from None
        if any(value != "ok" for value in (await check_readiness()).values()):
            raise RuntimeError("Production dependency readiness checks failed")
    reconciler = asyncio.create_task(run_reconciler())
    try:
        yield
    finally:
        reconciler.cancel()
        with suppress(asyncio.CancelledError):
            await reconciler
    logger.info("Intriqo Control Plane shutting down")


def create_app() -> FastAPI:
    """Create and configure the Intriqo control-plane FastAPI application."""
    settings = get_settings()
    settings.security_contract()

    app = FastAPI(
        title="Intriqo Control Plane",
        description=(
            "Security Operations Centre API — "
            "detection events, incidents, investigations, findings"
        ),
        version="0.1.0",
        docs_url=None if settings.self_hosted_origin else "/docs",
        redoc_url=None if settings.self_hosted_origin else "/redoc",
        openapi_url=None if settings.self_hosted_origin else "/openapi.json",
        lifespan=lifespan,
    )

    # ── CORS ──────────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allow_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Claim-Token", "Idempotency-Key"],
    )

    from intriqo.api.admission import AdmissionMiddleware
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    app.add_middleware(AdmissionMiddleware, settings=settings)
    if settings.app_env == "production":
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)

    # ── Error handlers ────────────────────────────────────────────────────────

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        """Return HTTPException details inside the standard {"error": {...}} envelope.

        Route handlers raise HTTPException(detail={"error": {"code": ..., "message": ...}}).
        Without this handler FastAPI would wrap that in {"detail": ...}, which doesn't
        match the contract. We unwrap it so callers always see {"error": {...}}.
        """
        detail = exc.detail
        if isinstance(detail, dict) and "error" in detail:
            content = detail  # already {"error": {"code": ..., "message": ...}}
        else:
            content = {"error": {"code": "HTTP_ERROR", "message": str(detail)}}
        headers = getattr(exc, "headers", None) or {}
        return JSONResponse(
            status_code=exc.status_code,
            content=content,
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Return Pydantic v2 validation errors in the standard envelope.

        Pydantic v2 includes the original exception object inside error['ctx']['error'].
        That object is not JSON-serialisable, so we sanitise each error dict before
        building the response.
        """
        def _sanitise(err: dict[str, Any]) -> dict[str, Any]:
            """Remove non-serialisable values (e.g. exception instances) from one error dict."""
            safe: dict[str, Any] = {}
            for k, v in err.items():
                if k in {"input", "ctx"}:
                    continue
                if k == "ctx" and isinstance(v, dict):
                    safe[k] = {ck: str(cv) if not isinstance(cv, (str, int, float, bool, type(None))) else cv
                                for ck, cv in v.items()}
                elif isinstance(v, (str, int, float, bool, list, dict, type(None))):
                    safe[k] = v
                else:
                    safe[k] = str(v)
            return safe

        errors = [_sanitise(e) for e in exc.errors()]
        first = errors[0] if errors else {}
        field = " → ".join(str(loc) for loc in first.get("loc", []))
        msg = first.get("msg", "Validation error")
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": f"{field}: {msg}" if field else msg,
                    "details": errors,
                }
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled request failure (%s)", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An unexpected error occurred",
                }
            },
        )

    # ── Health check ──────────────────────────────────────────────────────────
    @app.get("/live", tags=["health"])
    async def liveness():
        return {"status": "alive"}

    @app.get("/health", tags=["health"])
    async def health_check() -> dict[str, Any]:
        """Basic health check — reports application status and DB connectivity."""
        db_status = await _database_status()

        overall = "ok" if db_status == "ok" else "degraded"
        return {
            "status": overall,
            "service": "intriqo-control-plane",
            "version": "0.1.0",
            "checks": {"database": db_status},
        }

    @app.get("/ready", tags=["health"])
    async def readiness_check() -> JSONResponse:
        """Report whether the Control Plane can serve requests that need PostgreSQL."""
        from intriqo.api.readiness import check_readiness, operational_signals
        checks = await check_readiness()
        # Core dependency checks gate readiness; Phase 8.4 operational signals
        # (credential expiry, spool) are informational and never block startup.
        ready = all(checks.get(k) == "ok" for k in
                    ("database", "migrations", "privileges", "security", "reconciliation"))
        content = {
            "status": "ready" if ready else "not_ready",
            "service": "intriqo-control-plane",
            "version": "0.1.0",
            "checks": checks,
            "signals": operational_signals(),
        }
        return JSONResponse(
            status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": content["status"]} if settings.self_hosted_origin else content,
            headers={"X-Intriqo-Scope": "control-plane"},
        )

    if settings.self_hosted_origin:
        @app.get("/operational", tags=["health"])
        async def operational_check() -> JSONResponse:
            from intriqo.api.runtime_health import monitoring

            response = await readiness_check()
            state = monitoring(response.status_code == 200)["status"]
            return JSONResponse({"status": state}, status_code=200 if state == "ready" else 503)

    # ── Register v1 routers ───────────────────────────────────────────────────
    from intriqo.api.v1.router import v1_router  # noqa: PLC0415
    app.include_router(v1_router)

    return app


app = create_app()
