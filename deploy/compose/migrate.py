"""Apply the existing migrations, runtime grants, and service enrollment."""

import asyncio
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from secrets import token_urlsafe

from sqlalchemy import create_engine, text

os.environ["APP_ENV"] = "development"

from intriqo.auth.installed_credentials import WORKERS
from intriqo.auth.passwords import hash_password
from intriqo.config import get_settings
from intriqo.db.models.user import User
from intriqo.db.session import get_engine, get_session_factory
from sqlalchemy.dialects.postgresql import insert


async def enroll() -> None:
    async with get_session_factory()() as db:
        for username, _, _ in WORKERS.values():
            await db.execute(insert(User).values(
                id=str(uuid.uuid4()), username=username, email=f"{username}@service.invalid",
                hashed_password=hash_password(token_urlsafe(32)), role="AGENT", is_active=True,
                email_verified_at=datetime.now(timezone.utc),
            ).on_conflict_do_nothing(index_elements=[User.username]))
        await db.commit()
    await get_engine().dispose()


def main() -> None:
    engine = create_engine(get_settings().sync_database_url, hide_parameters=True)
    with engine.connect() as lock:
        lock.execute(text("SELECT pg_advisory_lock(7413035581041062)"))
        subprocess.run([
            sys.executable, "-m", "alembic", "-c", "control-plane/alembic.ini", "upgrade", "head",
        ], check=True)
        with engine.begin() as conn:
            conn.exec_driver_sql(Path("runtime-role.sql").read_text())
        asyncio.run(enroll())
    engine.dispose()


if __name__ == "__main__":
    main()
