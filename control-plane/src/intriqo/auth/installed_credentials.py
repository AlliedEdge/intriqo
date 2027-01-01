"""Rotate short-lived service credentials into per-worker mounted directories."""

import asyncio
import logging
import os
import tempfile
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from sqlalchemy import select

from intriqo.auth.tokens import create_access_token, service_scopes
from intriqo.config import get_settings
from intriqo.db.models.user import User
from intriqo.db.session import get_session_factory

logger = logging.getLogger(__name__)
WORKERS = {
    "spool": ("engine-ingester", "INTRIQO_CONTROL_PLANE_TOKEN", "EVENT_INGESTION"),
    "investigation": ("investigation-worker", "INTRIQO_AGENT_TOKEN", "INVESTIGATION"),
    "ml": ("ml-ingester", "INTRIQO_CONTROL_PLANE_TOKEN", "EVENT_INGESTION"),
}


async def _rotate(root: Path) -> None:
    async with get_session_factory()() as db:
        for worker, (username, variable, scope) in WORKERS.items():
            if worker == "ml" and os.environ.get("INTRIQO_INSTALL_PROFILE") == "native":
                continue
            target = root / worker / "token"
            user = await db.scalar(select(User).where(User.username == username))
            if not user or not user.is_active or user.role != "AGENT" or service_scopes(username) != [scope]:
                target.unlink(missing_ok=True)
                continue
            token = create_access_token(username, "AGENT", {
                "user_id": user.id, "auth_version": user.auth_version,
            })
            fd, temporary = tempfile.mkstemp(dir=target.parent)
            try:
                with os.fdopen(fd, "w") as output:
                    output.write(f"{variable}={token}\n")
                    output.flush()
                    if os.environ.get("INTRIQO_INSTALL_GROUP_CREDENTIALS") == "true":
                        os.fchmod(output.fileno(), 0o640)
                os.replace(temporary, target)
            finally:
                Path(temporary).unlink(missing_ok=True)


@asynccontextmanager
async def credentials():
    directory = os.environ.get("INTRIQO_INSTALL_CREDENTIALS")
    if not directory:
        yield
        return
    root = Path(directory)
    await _rotate(root)
    interval = get_settings().service_token_expire_minutes * 30

    async def renew() -> None:
        delay = interval
        while True:
            await asyncio.sleep(delay)
            try:
                await _rotate(root)
            except Exception as exc:
                logger.error("Credential renewal failed (%s)", type(exc).__name__)
                delay = 5
            else:
                delay = interval

    task = asyncio.create_task(renew())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
