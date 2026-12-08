#!/usr/bin/env python3
"""Secure unattended service-token renewal supervisor.

SECURITY BOUNDARY
-----------------
This script is part of the trusted computing base.  It has access to the JWT
signing key and the application database.  Any caller that can execute it with
appropriate credentials can issue tokens for the enrolled service identities.

Protect it accordingly:
  - Run under a dedicated operator account, not under any service identity.
  - Restrict read access to /etc/intriqo/secrets/api-signing-key.
  - Never call it from within a worker or agent process.
  - Log file and PID file must not be world-readable.

WHAT IT DOES
------------
1. Reads a static registry of enrolled service identities from /etc/intriqo/renew.conf
   (or the path in INTRIQO_RENEW_CONFIG).  The registry maps each subject to:
     - Its credential file path.
     - The environment-variable key to use in that file.
     - The PID file of the consuming service.
     - Whether to send SIGHUP (workers) or use engine token-file reload.
2. Reads the token from each credential file and decodes it (without verification,
   to avoid key dependency for expiry reading; verification happens at the API).
3. Renews tokens whose remaining lifetime is below INTRIQO_RENEW_LEAD_SECONDS
   (default 120, minimum 30).
4. Writes the new KEY=VALUE credential file atomically (temp file → rename).
5. Sends SIGHUP to the consuming process via its PID file.  The process must
   re-read its credential file on SIGHUP.  Engine reload uses SIGUSR1.
6. Sleeps for INTRIQO_RENEW_INTERVAL_SECONDS (default 30) and repeats.

WHAT IT NEVER DOES
------------------
- Never accepts a subject name or output path as a command-line argument.
- Never issues tokens for subjects not in the static registry.
- Never increases token scope or lifetime beyond configured values.
- Never retries more than INTRIQO_RENEW_MAX_ATTEMPTS times per subject.
- Never prints secret values to stdout, stderr or logs.
- Never creates world-readable credential files.
- Never follows symlinks when writing credential files.

CREDENTIAL FILE FORMAT
----------------------
Each credential file contains exactly one KEY=VALUE line:

    INTRIQO_CONTROL_PLANE_TOKEN=eyJ...

Workers read this via systemd EnvironmentFile and also via their credential
reload path on SIGHUP.  The engine reads INTRIQO_CONTROL_PLANE_TOKEN from the
environment at startup, and can receive updated values via SIGUSR1 if compiled
with the token-reload support added in Phase 8.4.

RENEWAL LIFECYCLE
-----------------
  Normal renewal (token not yet expired):
    1. Decode existing token to read exp claim.
    2. If remaining lifetime > lead time: skip.
    3. Issue new token (DB round-trip, signing).
    4. Write new KEY=VALUE file atomically.
    5. Signal consuming process to reload.
    6. Record renewed=True in audit.

  Renewal of an already-expired token:
    1. Decode existing token: exp claim is in the past.
    2. Issue new token (requires active, non-revoked identity in DB).
    3. Write and signal as above.
    If the identity has been revoked or disabled, issuance fails and the
    credential file is NOT updated.  The consuming process continues with its
    expired token; the API will reject it on the next request.

  Key rotation:
    After rotating JWT_SECRET_KEY (by updating /etc/intriqo/secrets/api-signing-key
    and restarting the API), the renewal supervisor re-issues all tokens signed
    with the new key on its next cycle.  Existing tokens signed with the old key
    are immediately invalid at the API.  Services will fail until the supervisor
    completes one renewal cycle; keep the cycle interval short during rotation.

  Revoked identity:
    The issue() call in identity-admin raises ValueError for a revoked or
    disabled identity.  The supervisor logs the failure and leaves the existing
    credential file unchanged.  The service continues running but its next
    authenticated request will be rejected by the API.

  Disabled account:
    Same as revoked.

CLOCK-SKEW ASSUMPTIONS
-----------------------
This supervisor and the API share the same clock on a single-host deployment.
No skew tolerance is required beyond the renewal lead time.
"""

from __future__ import annotations

import json
import logging
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

RENEW_CONFIG_PATH = os.environ.get(
    "INTRIQO_RENEW_CONFIG",
    "/etc/intriqo/renew.conf",
)
RENEW_LEAD_SECONDS = int(os.environ.get("INTRIQO_RENEW_LEAD_SECONDS", "120"))
RENEW_INTERVAL_SECONDS = int(os.environ.get("INTRIQO_RENEW_INTERVAL_SECONDS", "30"))
RENEW_MAX_ATTEMPTS = int(os.environ.get("INTRIQO_RENEW_MAX_ATTEMPTS", "3"))
RENEW_BACKOFF_BASE = float(os.environ.get("INTRIQO_RENEW_BACKOFF_SECONDS", "5"))
RENEW_LOG_LEVEL = os.environ.get("INTRIQO_RENEW_LOG_LEVEL", "info").upper()
RENEW_PID_FILE = os.environ.get("INTRIQO_RENEW_PID_FILE", "/run/intriqo/renew.pid")
# Phase 8.5: status file so the API readiness check can report renewal health
# without reading per-worker credential files directly.
RENEW_STATUS_FILE = os.environ.get(
    "INTRIQO_RENEW_STATUS_FILE", "/run/intriqo/renew-status.json"
)

# Minimum acceptable lead time — prevents misconfiguration that would cause
# continuous renewal storms.
_MINIMUM_LEAD_SECONDS = 30


# ---------------------------------------------------------------------------
# Registry entry
# ---------------------------------------------------------------------------

@dataclass
class ServiceEntry:
    """One enrolled service identity and its credential destination."""

    subject: str
    env_key: str           # variable name in the KEY=VALUE credential file
    credential_file: str   # absolute path to the credential file
    systemd_unit: str      # systemd unit name to signal after credential replacement
    reload_signal: int = signal.SIGHUP   # signal to send (SIGHUP for workers, SIGUSR1 for engine)
    attempts: int = 0
    last_failure: float = 0.0
    last_renewed: float = 0.0
    failures: list[str] = field(default_factory=list)
    # Fix C2 (RC5): track whether the last write succeeded but the reload signal
    # failed (e.g. service was temporarily inactive).  When True, the next cycle
    # will retry the signal even if the token is not near expiry, so the service
    # receives the signal once it restarts.
    reload_failed: bool = False


# ---------------------------------------------------------------------------
# Static registry — the only allowed identities for unattended renewal
# ---------------------------------------------------------------------------

def _build_static_registry() -> list[ServiceEntry]:
    """Return the fixed list of service identities eligible for unattended renewal.

    This list is the ONLY source of authority.  It is not read from the network,
    from worker processes, or from command-line arguments.  Any extension of the
    allowed set requires a code change and re-deployment.

    Base directories are environment-overridable (INTRIQO_SECRETS_BASE,
    INTRIQO_RUNTIME_BASE) so isolated acceptance harnesses can redirect the
    credential and PID locations without touching /etc.
    """
    base = os.environ.get("INTRIQO_SECRETS_BASE", "/etc/intriqo/secrets")
    return [
        ServiceEntry(
            subject="engine-ingester",
            env_key="INTRIQO_CONTROL_PLANE_TOKEN",
            credential_file=f"{base}/engine-token",
            systemd_unit="intriqo-engine.service",
            reload_signal=signal.SIGUSR1,     # engine token-file reload, Phase 8.4
        ),
        ServiceEntry(
            subject="inv-worker",
            env_key="INTRIQO_AGENT_TOKEN",
            credential_file=f"{base}/inv-token",
            systemd_unit="intriqo-worker@inv.service",
            reload_signal=signal.SIGHUP,
        ),
        ServiceEntry(
            subject="ti-worker",
            env_key="INTRIQO_AGENT_TOKEN",
            credential_file=f"{base}/ti-token",
            systemd_unit="intriqo-worker@ti.service",
            reload_signal=signal.SIGHUP,
        ),
        ServiceEntry(
            subject="cor-worker",
            env_key="INTRIQO_AGENT_TOKEN",
            credential_file=f"{base}/cor-token",
            systemd_unit="intriqo-worker@cor.service",
            reload_signal=signal.SIGHUP,
        ),
        ServiceEntry(
            subject="response-worker",
            env_key="INTRIQO_AGENT_TOKEN",
            credential_file=f"{base}/res-token",
            systemd_unit="intriqo-worker@res.service",
            reload_signal=signal.SIGHUP,
        ),
    ]


# ---------------------------------------------------------------------------
# Token expiry helpers (decode without verification — expiry only)
# ---------------------------------------------------------------------------

def _remaining_seconds(credential_file: str, env_key: str) -> float | None:
    """Return seconds until the credential in the file expires.

    Returns None if the file is missing, unreadable, or malformed.
    Does NOT verify the signature — that is the API's job.
    """
    try:
        path = pathlib.Path(credential_file)
        if not path.is_file() or path.is_symlink():
            return None
        raw = path.read_text().strip()
        # Credential file is KEY=VALUE; extract the value
        token = _extract_token(raw, env_key)
        if not token:
            return None
        # JWT is three base64url-encoded parts separated by dots
        parts = token.split(".")
        if len(parts) != 3:
            return None
        # Decode the payload (second part) without verification
        import base64
        # Add padding
        padded = parts[1] + "=" * (4 - len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool):
            return None
        return float(exp) - time.time()
    except Exception:
        return None


def _extract_token(raw: str, env_key: str) -> str:
    """Extract the JWT value from a KEY=VALUE credential file line."""
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith(f"{env_key}="):
            return line[len(env_key) + 1:]
    return ""


# ---------------------------------------------------------------------------
# Atomic credential file write
# ---------------------------------------------------------------------------

def _write_credential(entry: ServiceEntry, token: str, logger: logging.Logger) -> bool:
    """Write KEY=VALUE to the credential file atomically.

    Uses O_CREAT|O_WRONLY on a temp file in the same directory, sets mode 0640
    and preserves the existing file's GID (root:<service-group>), then renames.
    Never follows symlinks for the destination.

    Fix 6: preserve GID so the renewed credential file remains readable by
    the service account that owns the credential (e.g. root:intriqo-inv 0640).
    Without this os.chown call, mkstemp creates a root:root file and the worker
    process (intriqo-inv UID) cannot re-read it on SIGHUP.
    """
    dest = pathlib.Path(entry.credential_file)
    if dest.is_symlink():
        logger.error("credential file is a symlink — refusing to write: %s", dest)
        return False
    parent = dest.parent
    if not parent.is_dir():
        logger.error("credential file parent directory missing: %s", parent)
        return False

    # Preserve the existing file's GID so ownership is not lost on renewal.
    existing_gid = 0  # fall back to root if the file does not yet exist
    try:
        existing_gid = dest.stat().st_gid
    except FileNotFoundError:
        pass  # first issuance — will be provisioned with correct ownership by provision-credentials.sh

    # Write to a temp file in the same directory (same filesystem = atomic rename)
    try:
        fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".renew-")
        try:
            os.chmod(fd, 0o640)
            # Preserve root:<service-group> so the service UID can read the file.
            # Only possible when running as root (production); skip silently in
            # test harnesses where the supervisor runs as a non-root user.
            if os.getuid() == 0:
                os.chown(fd, 0, existing_gid)
            with os.fdopen(fd, "w") as f:
                f.write(f"{entry.env_key}={token}\n")
            # Atomic rename — never partial
            os.rename(tmp_path, str(dest))
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    except Exception as exc:
        # Do not log the token value under any circumstances
        logger.error("credential file write failed for %s: %s", entry.subject, type(exc).__name__)
        return False
    return True


# ---------------------------------------------------------------------------
# Service reload via systemctl (Fix 6)
# ---------------------------------------------------------------------------

def _reload_service(entry: ServiceEntry, logger: logging.Logger) -> bool:
    """Send the reload signal to the consuming service via systemctl kill.

    Fix 6: Use systemd's reliable process tracking rather than PID files.
    Fix C2 (RC5): Use --kill-whom=main to target only the main process (not
    subprocesses or other members of the service cgroup).  This ensures the
    signal reaches the intended worker/engine main process only.

    Returns True if systemctl exited 0 (signal delivered successfully).
    Returns False if the unit is not currently active — this is a durable
    state tracked in entry.reload_failed; the signal will be retried on the
    next renewal cycle once the service restarts.
    """
    sig_name = "SIGUSR1" if entry.reload_signal == signal.SIGUSR1 else "SIGHUP"
    try:
        result = subprocess.run(
            # --kill-whom=main targets only the main process (Type=exec main PID),
            # not subprocesses or the entire service cgroup.
            ["systemctl", "kill", "--kill-whom=main", f"--signal={sig_name}", entry.systemd_unit],
            capture_output=True,
            timeout=10,
        )
        if result.returncode == 0:
            logger.info("sent %s to %s (main process only)", sig_name, entry.systemd_unit)
            return True
        # Non-zero exit: unit not active, or systemctl failed.
        # This is not a hard error — the credential file has the new token and
        # the service will read it when it next starts.  entry.reload_failed
        # is set by the caller so the next cycle retries the signal.
        stderr = result.stderr.decode(errors="replace").strip()
        logger.warning(
            "systemctl kill %s returned %d: %s — service may be inactive; "
            "reload will be retried next cycle",
            entry.systemd_unit, result.returncode, stderr[:200],
        )
        return False
    except FileNotFoundError:
        logger.warning("systemctl not found — cannot signal %s", entry.systemd_unit)
        return False
    except subprocess.TimeoutExpired:
        logger.error("systemctl kill timed out for %s", entry.systemd_unit)
        return False
    except Exception as exc:
        logger.error("unexpected error reloading %s: %s", entry.systemd_unit, type(exc).__name__)
        return False


# ---------------------------------------------------------------------------
# Token issuance (uses identity-admin infrastructure)
# ---------------------------------------------------------------------------

def _issue_token(subject: str, logger: logging.Logger) -> str | None:
    """Issue a new bounded service token for subject via the existing DB-backed issuer.

    Returns the raw JWT string, or None on failure.
    Never raises; logs errors without revealing secret values.
    """
    try:
        import asyncio
        from intriqo.auth.tokens import create_access_token
        from intriqo.db.models.user import User
        from intriqo.db.session import get_engine, get_session_factory
        from sqlalchemy import select

        async def _issue() -> str:
            async with get_session_factory()() as db:
                user = await db.scalar(
                    select(User).where(User.username == subject)
                )
                if user is None:
                    raise ValueError(f"unknown identity: {subject}")
                if not user.is_active:
                    raise ValueError(f"disabled identity: {subject}")
                if user.role != "AGENT":
                    raise ValueError(f"non-service identity: {subject}")
                # Verify enrollment has not changed
                from intriqo.auth.tokens import service_scopes
                scopes = service_scopes(subject)
                if len(scopes) != 1:
                    raise ValueError(f"enrollment changed for {subject}: {scopes}")
                token = create_access_token(
                    subject,
                    "AGENT",
                    {"user_id": user.id, "auth_version": user.auth_version},
                )
                return token

        loop = asyncio.new_event_loop()
        try:
            token = loop.run_until_complete(_issue())
        finally:
            loop.run_until_complete(get_engine().dispose())
            loop.close()
        return token
    except Exception as exc:
        # Never reveal subject-specific details that might leak token values
        logger.warning("token issuance failed for %s: %s", subject, type(exc).__name__)
        return None


# ---------------------------------------------------------------------------
# Per-entry renewal logic
# ---------------------------------------------------------------------------

def _should_renew(entry: ServiceEntry, logger: logging.Logger) -> bool:
    """Return True if this entry needs renewal or a pending reload needs retry."""
    # Back off after repeated issuance failures (exponential, capped at 5 minutes)
    if entry.attempts > 0:
        backoff = min(RENEW_BACKOFF_BASE * (2 ** (entry.attempts - 1)), 300.0)
        if time.time() - entry.last_failure < backoff:
            return False

    # Fix C2 (RC5): if the last write succeeded but the reload signal was not
    # delivered (service was inactive), retry the signal even when the token is
    # not near expiry.  The credential file already contains the correct token —
    # we only need to signal the now-running service.
    if entry.reload_failed:
        logger.info(
            "pending reload retry for %s — service was inactive at last write",
            entry.subject,
        )
        return True

    remaining = _remaining_seconds(entry.credential_file, entry.env_key)
    if remaining is None:
        logger.info("cannot read token for %s — will attempt renewal", entry.subject)
        return True
    if remaining <= RENEW_LEAD_SECONDS:
        logger.info(
            "token for %s expires in %.0fs (lead=%ds) — renewing",
            entry.subject, remaining, RENEW_LEAD_SECONDS,
        )
        return True
    return False


def _renew_entry(entry: ServiceEntry, logger: logging.Logger) -> bool:
    """Attempt one renewal cycle for a single entry. Returns True on success.

    Fix C2 (RC5): when entry.reload_failed is True the credential is already
    fresh — only the signal needs to be retried, not the token issuance.
    """
    # Reload-only retry path: credential is fresh, service was just inactive
    if entry.reload_failed:
        reload_ok = _reload_service(entry, logger)
        if reload_ok:
            entry.reload_failed = False
            logger.info("deferred reload delivered for %s", entry.subject)
        else:
            logger.warning(
                "deferred reload for %s still failed — will retry next cycle",
                entry.subject,
            )
        return reload_ok

    for attempt in range(1, RENEW_MAX_ATTEMPTS + 1):
        logger.debug("renewal attempt %d/%d for %s", attempt, RENEW_MAX_ATTEMPTS, entry.subject)
        token = _issue_token(entry.subject, logger)
        if token is None:
            if attempt < RENEW_MAX_ATTEMPTS:
                time.sleep(RENEW_BACKOFF_BASE * attempt)
            continue

        if not _write_credential(entry, token, logger):
            if attempt < RENEW_MAX_ATTEMPTS:
                time.sleep(RENEW_BACKOFF_BASE * attempt)
            continue

        # Signal the consuming service to reload via systemctl kill --kill-whom=main.
        # Fix C2: record whether the signal was delivered. If the service is
        # currently inactive, reload_failed=True ensures we retry the signal
        # on the next cycle without issuing a new token unnecessarily.
        reload_ok = _reload_service(entry, logger)
        entry.reload_failed = not reload_ok

        entry.attempts = 0
        entry.last_renewed = time.time()
        logger.info(
            "token renewed for %s%s",
            entry.subject,
            "" if reload_ok else " (reload signal deferred — service inactive)",
        )
        return True

    entry.attempts += 1
    entry.last_failure = time.time()
    return False


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def _write_pid(path: str) -> None:
    p = pathlib.Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(str(os.getpid()) + "\n")


def main() -> int:
    # Validate configuration
    if RENEW_LEAD_SECONDS < _MINIMUM_LEAD_SECONDS:
        print(
            f"INTRIQO_RENEW_LEAD_SECONDS must be >= {_MINIMUM_LEAD_SECONDS}",
            file=sys.stderr,
        )
        return 1

    logging.basicConfig(
        level=getattr(logging, RENEW_LOG_LEVEL, logging.INFO),
        format="%(asctime)s [%(levelname)s] intriqo-renew: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
    )
    logger = logging.getLogger("intriqo.renew")

    # Add Control Plane source to Python path
    repo_root = pathlib.Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(repo_root / "control-plane" / "src"))

    # Build static registry
    registry = _build_static_registry()
    logger.info(
        "renewal supervisor starting: %d identities, lead=%ds, interval=%ds",
        len(registry), RENEW_LEAD_SECONDS, RENEW_INTERVAL_SECONDS,
    )

    try:
        _write_pid(RENEW_PID_FILE)
    except Exception:
        logger.warning("could not write PID file: %s", RENEW_PID_FILE)

    # Fix 7: use threading.Event for interruptible sleep.
    # The SIGTERM handler sets _stop_event, which wakes any in-progress
    # Event.wait() immediately — no need to wait for the full sleep interval.
    # This ensures the supervisor exits cleanly within TimeoutStopSec.
    _stop_event = threading.Event()

    def _request_stop(signum: int, _frame: Any) -> None:
        logger.info("received signal %d — stopping after current cycle", signum)
        _stop_event.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    while not _stop_event.is_set():
        cycle_start = time.monotonic()
        cycle_failures = 0
        for entry in registry:
            if _stop_event.is_set():
                break
            try:
                if _should_renew(entry, logger):
                    success = _renew_entry(entry, logger)
                    if not success:
                        cycle_failures += 1
                        logger.error(
                            "renewal failed for %s after %d attempts (total failures: %d)",
                            entry.subject, RENEW_MAX_ATTEMPTS, entry.attempts,
                        )
            except Exception as exc:
                cycle_failures += 1
                logger.error(
                    "unexpected renewal error for %s: %s",
                    entry.subject, type(exc).__name__,
                )

        # Phase 8.5/8.6A: write sanitized status for API operational signals.
        # Never include token values, secrets or file contents.
        # Phase 8.6A: add per-subject credential expiry (computed from the
        # token's exp claim, not the token itself) so the API does not
        # need to read raw worker JWT files.
        credential_expiry: dict[str, float] = {}
        for entry in registry:
            remaining = _remaining_seconds(entry.credential_file, entry.env_key)
            credential_expiry[entry.subject] = (
                round(remaining, 1) if remaining is not None else None
            )
        valid_expiries = [v for v in credential_expiry.values() if v is not None]
        min_expiry = min(valid_expiries) if valid_expiries else None

        try:
            status_payload = {
                "supervisor_pid": os.getpid(),
                "last_cycle_at": time.time(),
                "subjects": [e.subject for e in registry],
                "last_renewed": {e.subject: e.last_renewed for e in registry if e.last_renewed},
                "failed_subjects": [e.subject for e in registry if e.attempts > 0],
                "cycle_failures": cycle_failures,
                "credential_expiry": credential_expiry,
                "min_expiry_seconds": round(min_expiry, 1) if min_expiry is not None else None,
            }
            status_path = pathlib.Path(RENEW_STATUS_FILE)
            status_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_fd, tmp_path = tempfile.mkstemp(dir=status_path.parent)
            # Fix 4: mode 0644 so the API process (different UID) can read it.
            # Status files contain no secrets — only expiry durations and flags.
            os.chmod(tmp_fd, 0o644)
            with os.fdopen(tmp_fd, "w") as sf:
                json.dump(status_payload, sf)
            os.replace(tmp_path, str(status_path))
        except Exception:
            pass  # Status write is best-effort; never affects renewal

        elapsed = time.monotonic() - cycle_start
        sleep_time = max(0.0, RENEW_INTERVAL_SECONDS - elapsed)
        if sleep_time > 0:
            # Fix 7: interruptible sleep — wakes immediately on SIGTERM/SIGINT.
            _stop_event.wait(timeout=sleep_time)

    logger.info("renewal supervisor stopped")
    try:
        pathlib.Path(RENEW_PID_FILE).unlink(missing_ok=True)
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
