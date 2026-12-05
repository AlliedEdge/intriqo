#!/usr/bin/env python3
"""Local operator-only provisioning, revocation and bounded service issuance.

Run with private Control Plane configuration and privileged operator DB credentials.
No HTTP route or worker renewal credential is provided. Tokens are written only to
new mode-0600 files; do not pass passwords or signing keys on the command line.
"""

import argparse
import asyncio
import getpass
import os
import secrets
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "control-plane/src"))


async def run(args):
    from intriqo.auth.passwords import hash_password
    from intriqo.auth.tokens import create_access_token, service_scopes
    from intriqo.db.models.user import User
    from intriqo.db.session import get_engine, get_session_factory
    from intriqo.services.audit_service import record
    from sqlalchemy import select

    async with get_session_factory()() as db:
        user = await db.scalar(
            select(User).where(User.username == args.subject).with_for_update()
        )
        if args.action == "provision":
            if user is not None:
                raise ValueError("Identity already exists")
            if args.role == "AGENT" and len(service_scopes(args.subject)) != 1:
                raise ValueError("Service requires exactly one configured enrollment")
            password = (
                secrets.token_urlsafe(48)
                if args.role == "AGENT"
                else getpass.getpass("New human password: ")
            )
            if len(password) < 14:
                raise ValueError("Password must contain at least 14 characters")
            user = User(
                id=str(uuid.uuid4()),
                username=args.subject,
                email=args.email,
                role=args.role,
                hashed_password=hash_password(password),
                is_active=True,
                email_verified_at=datetime.now(timezone.utc),
                auth_version=0,
            )
            db.add(user)
        elif user is None:
            raise ValueError("Unknown identity")
        elif args.action == "revoke":
            user.auth_version += 1
            user.is_active = False
        elif args.action == "issue":
            if (
                user.role != "AGENT"
                or not user.is_active
                or len(service_scopes(user.username)) != 1
            ):
                raise ValueError("Active singly enrolled service identity required")
            token = create_access_token(
                user.username,
                "AGENT",
                {"user_id": user.id, "auth_version": user.auth_version},
            )
        await record(
            db,
            actor="local-identity-operator",
            action="IDENTITY_" + args.action.upper(),
            resource_type="user",
            resource_id=user.id,
        )
        await db.commit()
        if args.action == "issue":
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as output:
                output.write(token + "\n")
    await get_engine().dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["provision", "revoke", "issue"])
    parser.add_argument("--subject", required=True)
    parser.add_argument("--role", choices=["ADMIN", "ANALYST", "AGENT"])
    parser.add_argument("--email")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.action == "provision" and (not args.email or not args.role):
        parser.error("Provision requires --email and --role")
    if args.action == "issue" and not args.output:
        parser.error("Issue requires a new --output file")
    try:
        asyncio.run(run(args))
    except Exception:
        print(
            "Identity operation failed; verify private configuration and account state",
            file=sys.stderr,
        )
        return 1
    print("Identity operation completed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
