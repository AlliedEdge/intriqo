"""Credential reload support for the specialist worker polling loop.

When the renewal supervisor writes a new credential file and sends SIGHUP, the
worker must load the new token without dropping any in-progress task.

Design
------
The worker polls in a loop:  while not stop.is_set(): poll_once(); stop.wait()

We add a reload signal handler that:
  1. Sets a ``reload_requested`` flag (thread-safe via threading.Event).
  2. Does NOT interrupt an in-progress poll_once() call.
  3. After the current poll_once() completes, the main loop detects the flag,
     reads the new token from the credential file, and reconstructs the
     ControlPlaneClient with the updated token.

Credential file format
----------------------
The credential file contains exactly one KEY=VALUE line, e.g.:
    INTRIQO_AGENT_TOKEN=eyJ...

This is the same KEY=VALUE format written by the renewal supervisor and read by
systemd EnvironmentFile.  It is NOT the same as a raw JWT file written by
identity-admin.py (which contains only the bare JWT string).

Task ownership during reload
-----------------------------
If a task is currently claimed, the worker MUST NOT reload its credential while
the claim token is in use.  The claim token is part of the lease proof and is
distinct from the service JWT.  Reloading the service JWT between claim and
finding submission is safe because the API validates the service JWT independently
at each request, and finding submission uses the original claim token (lease
proof) rather than re-authenticating the task ownership.

Reload does not change:
  - Task IDs being processed.
  - Claim tokens held by the current task.
  - Heartbeat semantics.
  - Finding hashes or evidence scope.

Revoked or expired credential
-------------------------------
If the credential file is unreadable or the extracted JWT is empty, the worker
treats this as a reload failure and exits cleanly (exit code 1) so systemd can
restart it after the renewal supervisor has resolved the issue.  This prevents
the worker from silently operating with a known-bad credential.
"""

from __future__ import annotations

import logging
import os
import pathlib
import signal
import threading
from collections.abc import Callable
from types import FrameType
from typing import Any

logger = logging.getLogger("intriqo.agents.credential_reload")

_RELOAD_REQUESTED: threading.Event = threading.Event()
_RELOAD_FAILED: bool = False


def _handle_sighup(signum: int, _frame: Any) -> None:
    logger.info("SIGHUP received — scheduling credential reload after current poll")
    _RELOAD_REQUESTED.set()


def install_reload_handler() -> Callable[[int, FrameType | None], object] | int | None:
    """Install SIGHUP handler for credential reload.

    Returns the previous SIGHUP handler so the caller can restore it on exit.
    Call once at startup.
    """
    previous = signal.getsignal(signal.SIGHUP)
    signal.signal(signal.SIGHUP, _handle_sighup)
    logger.debug("credential reload handler installed (SIGHUP)")
    return previous


def reload_requested() -> bool:
    """Return True if a reload has been requested since the last call to clear_reload()."""
    return _RELOAD_REQUESTED.is_set()


def clear_reload() -> None:
    """Clear the reload flag after successfully applying the new credential."""
    _RELOAD_REQUESTED.clear()


def read_token_from_file(credential_file: str, env_key: str = "INTRIQO_AGENT_TOKEN") -> str | None:
    """Read the JWT value from a KEY=VALUE credential file.

    Returns None if the file is missing, unreadable, is a symlink, or does not
    contain the expected key.  Never raises.

    Security:
      - Refuses to read symlinks (prevents symlink substitution attacks).
      - Reads only the first matching KEY=VALUE line.
      - Does not evaluate any shell metacharacters.
    """
    try:
        path = pathlib.Path(credential_file)
        if path.is_symlink():
            logger.error("credential file is a symlink — refusing to read: %s", credential_file)
            return None
        if not path.is_file():
            logger.warning("credential file not found: %s", credential_file)
            return None
        # Verify file permissions are not world-readable
        stat = path.stat()
        if stat.st_mode & 0o004:
            logger.warning("credential file is world-readable: %s", credential_file)
        raw = path.read_text()
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith(f"{env_key}="):
                token = line[len(env_key) + 1:]
                if token:
                    return token
        logger.warning("key %s not found in credential file: %s", env_key, credential_file)
        return None
    except Exception as exc:
        logger.error("credential file read error: %s", type(exc).__name__)
        return None


def get_credential_file() -> str | None:
    """Return the credential file path from the environment, or None."""
    return os.environ.get("INTRIQO_CREDENTIAL_FILE")


def apply_credential_reload(
    credential_file: str | None,
    env_key: str = "INTRIQO_AGENT_TOKEN",
) -> str | None:
    """Read the new token from the credential file.

    Returns the new token string if successful, or None if the reload failed.
    On None, the caller should exit cleanly to allow systemd to restart with
    fresh credentials.
    """
    if not credential_file:
        # No credential file configured — the token came from the environment
        # at startup and cannot be hot-reloaded.  Exit cleanly so systemd
        # restarts with the updated environment from the new EnvironmentFile.
        logger.info(
            "no INTRIQO_CREDENTIAL_FILE configured — signalling clean exit for systemd restart"
        )
        return None

    token = read_token_from_file(credential_file, env_key)
    if token is None:
        logger.error(
            "credential reload failed — no valid token in %s; exiting for systemd restart",
            credential_file,
        )
        return None

    logger.info("credential reloaded from %s", credential_file)
    return token
