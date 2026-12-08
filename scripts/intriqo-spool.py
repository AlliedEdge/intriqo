#!/usr/bin/env python3
"""Durable bounded event spool for the INTRIQO C++ IDS engine.

ARCHITECTURE
------------
The engine writes security events as JSONL to a file sink.  This service tails
that file, persists each event to a local SQLite database before acknowledging
it as "seen", and delivers each event to the Control Plane with bounded retry.

Separation of concerns:
  - The C++ engine never loses events to delivery failures; it always writes to
    the durable spool file.
  - This service owns the delivery-state machine: PENDING → DELIVERING →
    DELIVERED | QUARANTINED.
  - The Control Plane deduplicates by event_id, so safe at-least-once delivery
    is preserved across restarts.

DURABILITY BOUNDARY
-------------------
Events are durable once they are written to the C++ engine output file AND
flushed.  This service reads the file; a process crash between the engine's
file flush and this service's SQLite INSERT loses at most the events written to
the file after the last committed read position.  This window is bounded by
INTRIQO_SPOOL_TAIL_INTERVAL_SECONDS (default 0.5 s).

The SQLite database uses WAL mode so a crash during INSERT does not corrupt
already-committed rows.

DELIVERY STATE MACHINE
----------------------

  PENDING  ──► DELIVERING ──► DELIVERED  (normal path)
               │
               ├──► PENDING   (transient error: connection refused, timeout,
               │               5xx, 408, 429 — with exponential backoff)
               │
               └──► QUARANTINED  (permanent: 401, 403, invalid payload,
                                  conflicting duplicate with different hash,
                                  max retries exceeded)

DEDUPLICATION
-------------
The Control Plane accepts an event identified by event_id.  If the API returns
409, this service fetches the existing event by event_id and compares the
content_hash.  If they match, the event is marked DELIVERED (idempotent).  If
they differ, the event is QUARANTINED as a conflicting duplicate.

HTTP 409 alone is NOT sufficient to mark an event DELIVERED — a 409 can also
indicate a schema conflict or a workflow guard rejection on a different resource.

CONFIGURATION
-------------
Environment variables (all optional):

  INTRIQO_SPOOL_INPUT_FILE     Path to the engine output JSONL file
                               Default: /var/lib/intriqo/engine/events.jsonl
  INTRIQO_SPOOL_DB             SQLite database path
                               Default: /var/lib/intriqo/spool/events.db
  INTRIQO_SPOOL_MAX_EVENTS     Maximum events kept in DB (capacity bound)
                               Default: 50000
  INTRIQO_SPOOL_MAX_BYTES      Approximate maximum DB size in bytes (soft limit)
                               Default: 536870912 (512 MiB)
  INTRIQO_SPOOL_TAIL_INTERVAL  File tail poll interval in seconds
                               Default: 0.5
  INTRIQO_SPOOL_RETRY_MAX      Maximum delivery attempts before quarantine
                               Default: 10
  INTRIQO_SPOOL_RETRY_BASE     Base backoff seconds (doubles each retry)
                               Default: 2
  INTRIQO_SPOOL_RETRY_MAX_WAIT Maximum backoff seconds
                               Default: 300
  INTRIQO_CONTROL_PLANE_URL    API base URL
                               Default: http://127.0.0.1:18000
  INTRIQO_CONTROL_PLANE_TOKEN  Bearer token (or use INTRIQO_CREDENTIAL_FILE)
  INTRIQO_CREDENTIAL_FILE      KEY=VALUE credential file for token reload
  INTRIQO_SPOOL_LOG_LEVEL      Logging level (default: info)
  INTRIQO_SPOOL_DISK_FREE_MIN  Minimum free disk bytes before degraded status
                               Default: 536870912 (512 MiB)
"""

from __future__ import annotations

import enum
import hashlib
import json
import logging
import os
import pathlib
import signal
import sqlite3
import sys
import tempfile
import threading
import time
from typing import Any

import httpx

logger = logging.getLogger("intriqo.spool")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class Config:
    input_file: str = os.environ.get(
        "INTRIQO_SPOOL_INPUT_FILE", "/var/lib/intriqo/engine/events.jsonl"
    )
    db_path: str = os.environ.get(
        "INTRIQO_SPOOL_DB", "/var/lib/intriqo/spool/events.db"
    )
    max_events: int = int(os.environ.get("INTRIQO_SPOOL_MAX_EVENTS", "50000"))
    max_bytes: int = int(os.environ.get("INTRIQO_SPOOL_MAX_BYTES", str(512 * 1024 * 1024)))
    tail_interval: float = float(os.environ.get("INTRIQO_SPOOL_TAIL_INTERVAL", "0.5"))
    retry_max: int = int(os.environ.get("INTRIQO_SPOOL_RETRY_MAX", "10"))
    retry_base: float = float(os.environ.get("INTRIQO_SPOOL_RETRY_BASE", "2"))
    retry_max_wait: float = float(os.environ.get("INTRIQO_SPOOL_RETRY_MAX_WAIT", "300"))
    base_url: str = os.environ.get(
        "INTRIQO_CONTROL_PLANE_URL", "http://127.0.0.1:18000"
    ).rstrip("/")
    token: str = os.environ.get("INTRIQO_CONTROL_PLANE_TOKEN", "")
    credential_file: str = os.environ.get("INTRIQO_CREDENTIAL_FILE", "")
    log_level: str = os.environ.get("INTRIQO_SPOOL_LOG_LEVEL", "info").upper()
    disk_free_min: int = int(os.environ.get("INTRIQO_SPOOL_DISK_FREE_MIN",
                                            str(512 * 1024 * 1024)))
    # Maximum JSONL input file size before warning (not enforced by spool;
    # the engine must be restarted or the file rotated by the operator).
    input_file_warn_bytes: int = int(os.environ.get(
        "INTRIQO_SPOOL_INPUT_FILE_WARN_BYTES", str(256 * 1024 * 1024)
    ))
    # Maximum quarantined events before health reports degraded status.
    max_quarantine_warn: int = int(os.environ.get("INTRIQO_SPOOL_MAX_QUARANTINE_WARN", "10"))
    # Phase 8.6A: enforceable input rotation.
    # When the input file exceeds this size AND all bytes have been ingested
    # (cursor is at EOF), the spool rotates it to <name>.N (no longer read)
    # and starts a fresh file.  The engine appends to the new file.
    # The rotated file is deleted after rotation_retention_seconds (default
    # 24h) — all events in it are already in SQLite.
    input_rotate_bytes: int = int(os.environ.get(
        "INTRIQO_SPOOL_INPUT_ROTATE_BYTES", str(128 * 1024 * 1024)
    ))
    # How long rotated files are kept on disk (seconds). 0 = delete immediately
    # after rotation.  Default: 24h for forensic inspection.
    rotation_retention_seconds: int = int(os.environ.get(
        "INTRIQO_SPOOL_ROTATION_RETENTION_SECONDS", str(86400)
    ))
    # Hard cap on quarantined events.  When reached, NEW events are dropped
    # (overflow counter incremented) until the operator resolves the quarantine.
    max_quarantine_hard: int = int(os.environ.get(
        "INTRIQO_SPOOL_MAX_QUARANTINE_HARD", "1000"
    ))


cfg = Config()

# Serialises all spool DB mutations. The single-process main loop is
# single-threaded, but this also makes enqueue safe for any concurrent
# producer (and for the unit tests that exercise it).
_db_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Delivery state
# ---------------------------------------------------------------------------

class State(str, enum.Enum):
    PENDING = "PENDING"
    DELIVERING = "DELIVERING"
    DELIVERED = "DELIVERED"
    QUARANTINED = "QUARANTINED"


# ---------------------------------------------------------------------------
# SQLite schema and helpers
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS spool (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id     TEXT NOT NULL UNIQUE,
    content_hash TEXT NOT NULL,
    payload      TEXT NOT NULL,
    state        TEXT NOT NULL DEFAULT 'PENDING',
    attempts     INTEGER NOT NULL DEFAULT 0,
    next_attempt REAL NOT NULL DEFAULT 0,
    quarantine_reason TEXT,
    created_at   REAL NOT NULL,
    updated_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_state_next ON spool(state, next_attempt);
CREATE INDEX IF NOT EXISTS idx_event_id   ON spool(event_id);

CREATE TABLE IF NOT EXISTS read_position (
    id       INTEGER PRIMARY KEY CHECK(id = 1),
    byte_pos INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO read_position(id, byte_pos) VALUES (1, 0);

CREATE TABLE IF NOT EXISTS spool_stats (
    id               INTEGER PRIMARY KEY CHECK(id = 1),
    total_enqueued   INTEGER NOT NULL DEFAULT 0,
    total_delivered  INTEGER NOT NULL DEFAULT 0,
    total_quarantine INTEGER NOT NULL DEFAULT 0,
    total_overflow   INTEGER NOT NULL DEFAULT 0,
    delivery_failures INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO spool_stats(id) VALUES (1);
"""


def _content_hash(payload: str) -> str:
    return hashlib.sha256(payload.encode()).hexdigest()


def open_db(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path, timeout=10, isolation_level=None, check_same_thread=False)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript(SCHEMA)
    return db


# ---------------------------------------------------------------------------
# Token management
# ---------------------------------------------------------------------------

_current_token: str = cfg.token


def _read_token_from_file(path: str) -> str:
    """Read INTRIQO_CONTROL_PLANE_TOKEN from a KEY=VALUE credential file."""
    try:
        p = pathlib.Path(path)
        if p.is_symlink() or not p.is_file():
            return ""
        for line in p.read_text().splitlines():
            line = line.strip()
            if line.startswith("INTRIQO_CONTROL_PLANE_TOKEN="):
                return line[len("INTRIQO_CONTROL_PLANE_TOKEN="):]
    except Exception:
        pass
    return ""


def get_token() -> str:
    global _current_token
    if cfg.credential_file:
        t = _read_token_from_file(cfg.credential_file)
        if t:
            _current_token = t
    return _current_token


def _auth_headers() -> dict[str, str]:
    t = get_token()
    if not t:
        return {}
    return {"Authorization": f"Bearer {t}"}


# ---------------------------------------------------------------------------
# HTTP delivery helpers
# ---------------------------------------------------------------------------

class DeliveryResult(str, enum.Enum):
    DELIVERED = "delivered"
    DUPLICATE = "duplicate"           # idempotent 409 (same hash)
    CONFLICTING = "conflicting"       # 409 with different hash — quarantine
    TRANSIENT = "transient"           # retry-able error
    PERMANENT = "permanent"           # quarantine immediately


def _deliver_one(
    client: httpx.Client,
    payload: str,
    event_id: str,
    content_hash: str,
) -> tuple[DeliveryResult, str]:
    """Attempt one delivery.  Returns (result, detail)."""
    endpoint = cfg.base_url + "/api/v1/events"
    try:
        resp = client.post(
            endpoint,
            content=payload.encode(),
            headers={**_auth_headers(), "Content-Type": "application/json"},
        )
    except httpx.TimeoutException:
        return DeliveryResult.TRANSIENT, "timeout"
    except httpx.ConnectError:
        return DeliveryResult.TRANSIENT, "connection_refused"
    except httpx.HTTPError as exc:
        return DeliveryResult.TRANSIENT, f"http_error:{type(exc).__name__}"

    code = resp.status_code

    if 200 <= code < 300:
        return DeliveryResult.DELIVERED, str(code)

    if code in (408, 429, 500, 502, 503, 504):
        return DeliveryResult.TRANSIENT, str(code)

    if code in (401, 403):
        # Before declaring permanent, attempt to reload the credential file.
        # get_token() reads from cfg.credential_file path on every call, using
        # pathlib.Path.read_text().  After atomic rename (tempfile → final path)
        # the new inode is at the same path, so read_text() always sees the
        # current content — no inode pinning from EnvironmentFile= at startup.
        # Compare against _current_token (the token we just used) not cfg.token
        # (the original startup value) so this retry fires only when the credential
        # has actually changed since the last delivery attempt.
        if cfg.credential_file:
            previous_token = _current_token
            reloaded = get_token()  # re-reads credential file path from disk
            if reloaded and reloaded != previous_token:
                # Token changed — retry once immediately with the new credential
                try:
                    resp2 = client.post(
                        endpoint,
                        content=payload.encode(),
                        headers={**_auth_headers(), "Content-Type": "application/json"},
                    )
                    if 200 <= resp2.status_code < 300:
                        return DeliveryResult.DELIVERED, str(resp2.status_code)
                    if resp2.status_code in (401, 403):
                        return DeliveryResult.PERMANENT, f"auth_{resp2.status_code}"
                    if resp2.status_code in (408, 429, 500, 502, 503, 504):
                        return DeliveryResult.TRANSIENT, str(resp2.status_code)
                except Exception:
                    pass
        return DeliveryResult.PERMANENT, f"auth_{code}"

    if code == 409:
        # Determine if this is an idempotent duplicate or a conflicting one
        return _resolve_409(client, event_id, content_hash, payload)

    if code == 422:
        return DeliveryResult.PERMANENT, "invalid_payload_422"

    return DeliveryResult.TRANSIENT, f"unexpected_{code}"


def _canonical_event_hash(event: dict) -> str:
    """Compute a canonical hash of immutable security event fields.

    Used to decide whether a 409 response is an idempotent duplicate or a
    conflicting event sharing the same event_id.

    Immutable fields: event_id, event_type, severity, source_address,
    destination_address, timestamp, description, and the full details dict.
    ingested_at and relationship fields (linked_*) are mutable and excluded.
    """
    canonical = {
        "event_id": event.get("event_id", ""),
        "event_type": event.get("event_type", ""),
        "severity": event.get("severity", ""),
        "source_address": event.get("source_address", ""),
        "destination_address": event.get("destination_address", ""),
        "timestamp": event.get("timestamp", ""),
        "description": event.get("description"),
        "details": event.get("details") or {},
    }
    return hashlib.sha256(
        json.dumps(canonical, sort_keys=True, default=str).encode()
    ).hexdigest()


def _resolve_409(
    client: httpx.Client,
    event_id: str,
    content_hash: str,
    payload: str,
) -> tuple[DeliveryResult, str]:
    """Fetch the stored event and compare all immutable fields to classify a 409.

    Uses a canonical hash of event_id, event_type, severity, source_address,
    destination_address, timestamp, description and details.  A match across
    all immutable fields → idempotent duplicate (safe to acknowledge).
    Any divergence → conflicting duplicate (quarantine).

    This is more complete than comparing only four address fields; it prevents
    silent acceptance of events with the same ID but different ports, timestamps
    or evidence payloads.
    """
    try:
        resp = client.get(
            cfg.base_url + f"/api/v1/events/{event_id}",
            headers=_auth_headers(),
        )
        if resp.status_code == 200:
            stored = resp.json()
            sent = json.loads(payload)
            stored_hash = _canonical_event_hash(stored)
            sent_hash = _canonical_event_hash(sent)
            if stored_hash == sent_hash:
                return DeliveryResult.DUPLICATE, "idempotent_409"
            return DeliveryResult.CONFLICTING, "conflicting_duplicate"
        if resp.status_code in (401, 403):
            # Can't read the stored event — treat as permanent auth failure
            return DeliveryResult.PERMANENT, f"auth_{resp.status_code}_on_verify"
    except Exception:
        pass
    # Can't verify — treat as transient so the event is retried.
    return DeliveryResult.TRANSIENT, "409_unverified"


# ---------------------------------------------------------------------------
# Spool ingestion (read engine output file)
# ---------------------------------------------------------------------------

def _ingest_line(db: sqlite3.Connection, line: bytes) -> bool:
    """Parse one JSONL line and insert into spool if not already seen."""
    try:
        payload = line.decode("utf-8", errors="replace").strip()
        if not payload:
            return True
        data = json.loads(payload)
        event_id = str(data.get("event_id", ""))
        if not event_id:
            logger.warning("event without event_id — skipping")
            return True
        chash = _content_hash(payload)
        now = time.time()

        with _db_lock, db:
            # Check capacity before inserting
            count = db.execute("SELECT COUNT(*) FROM spool WHERE state != 'DELIVERED'").fetchone()[0]
            if count >= cfg.max_events:
                db.execute(
                    "UPDATE spool_stats SET total_overflow = total_overflow + 1 WHERE id = 1"
                )
                logger.warning("spool capacity exceeded (%d events) — dropping event %s",
                               cfg.max_events, event_id[:16])
                return False

            # Phase 8.6A: hard quarantine cap — new events are dropped when
            # too many events are already quarantined and unresolved.
            quarantined = db.execute(
                "SELECT COUNT(*) FROM spool WHERE state = 'QUARANTINED'"
            ).fetchone()[0]
            if quarantined >= cfg.max_quarantine_hard:
                db.execute(
                    "UPDATE spool_stats SET total_overflow = total_overflow + 1 WHERE id = 1"
                )
                logger.error(
                    "quarantine cap reached (%d/%d) — dropping new event %s; "
                    "operator must resolve quarantined events",
                    quarantined, cfg.max_quarantine_hard, event_id[:16],
                )
                return False

            try:
                db.execute(
                    """INSERT INTO spool(event_id, content_hash, payload, state,
                       next_attempt, created_at, updated_at)
                       VALUES (?, ?, ?, 'PENDING', ?, ?, ?)""",
                    (event_id, chash, payload, now, now, now),
                )
                db.execute(
                    "UPDATE spool_stats SET total_enqueued = total_enqueued + 1 WHERE id = 1"
                )
                logger.debug("enqueued event %s", event_id[:16])
            except sqlite3.IntegrityError:
                # Already in spool (duplicate event_id from engine restart)
                logger.debug("event %s already in spool — skipping", event_id[:16])
        return True
    except json.JSONDecodeError as exc:
        logger.warning("malformed JSONL line: %s", exc)
        return True
    except Exception as exc:
        logger.error("ingest error: %s", type(exc).__name__)
        return True


def tail_input_file(db: sqlite3.Connection) -> int:
    """Read new lines from the engine output file. Returns lines ingested."""
    input_path = cfg.input_file
    if not pathlib.Path(input_path).exists():
        return 0

    row = db.execute("SELECT byte_pos FROM read_position WHERE id = 1").fetchone()
    pos = row[0] if row else 0

    ingested = 0
    try:
        with open(input_path, "rb") as f:
            f.seek(0, 2)
            end = f.tell()
            if pos > end:
                # File was rotated/truncated — reset position
                logger.info("input file shrunk (rotation?) — resetting read position")
                pos = 0
            if pos == end:
                return 0
            f.seek(pos)
            # Read all complete lines
            buf = b""
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                buf += chunk
            # Process complete lines only
            lines = buf.split(b"\n")
            # Last element may be partial — do not advance past it
            complete = lines[:-1]
            remainder = lines[-1]
            for line in complete:
                if line:
                    _ingest_line(db, line)
                    ingested += 1
            new_pos = pos + len(buf) - len(remainder)
            with db:
                db.execute(
                    "UPDATE read_position SET byte_pos = ? WHERE id = 1", (new_pos,)
                )
    except OSError as exc:
        logger.error("input file read error: %s", exc)
    return ingested


# ---------------------------------------------------------------------------
# Delivery loop
# ---------------------------------------------------------------------------

def _next_attempt_time(attempts: int) -> float:
    backoff = min(cfg.retry_base * (2 ** attempts), cfg.retry_max_wait)
    return time.time() + backoff


def deliver_pending(db: sqlite3.Connection, client: httpx.Client) -> int:
    """Deliver PENDING events due for a retry attempt. Returns events processed."""
    now = time.time()
    rows = db.execute(
        """SELECT id, event_id, content_hash, payload, attempts
           FROM spool
           WHERE state = 'PENDING' AND next_attempt <= ?
           LIMIT 100""",
        (now,),
    ).fetchall()

    for row_id, event_id, chash, payload, attempts in rows:
        with _db_lock:
            # Mark as DELIVERING (crash-safe — we'll recover DELIVERING on restart)
            with db:
                db.execute(
                    "UPDATE spool SET state='DELIVERING', attempts=attempts+1, updated_at=? WHERE id=?",
                    (time.time(), row_id),
                )

        result, detail = _deliver_one(client, payload, event_id, chash)

        with _db_lock:
            with db:
                now2 = time.time()
            if result == DeliveryResult.DELIVERED:
                db.execute(
                    "UPDATE spool SET state='DELIVERED', updated_at=? WHERE id=?",
                    (now2, row_id),
                )
                db.execute(
                    "UPDATE spool_stats SET total_delivered = total_delivered+1 WHERE id=1"
                )
                logger.info("delivered event %s (attempt %d)", event_id[:16], attempts + 1)

            elif result == DeliveryResult.DUPLICATE:
                db.execute(
                    "UPDATE spool SET state='DELIVERED', updated_at=? WHERE id=?",
                    (now2, row_id),
                )
                db.execute(
                    "UPDATE spool_stats SET total_delivered = total_delivered+1 WHERE id=1"
                )
                logger.info("event %s already accepted (idempotent 409)", event_id[:16])

            elif result in (DeliveryResult.CONFLICTING, DeliveryResult.PERMANENT):
                db.execute(
                    """UPDATE spool SET state='QUARANTINED', quarantine_reason=?,
                       updated_at=? WHERE id=?""",
                    (f"{result.value}:{detail}", now2, row_id),
                )
                db.execute(
                    "UPDATE spool_stats SET total_quarantine=total_quarantine+1 WHERE id=1"
                )
                logger.warning(
                    "event %s quarantined: %s/%s", event_id[:16], result.value, detail
                )

            else:  # TRANSIENT
                new_attempts = attempts + 1
                if new_attempts >= cfg.retry_max:
                    db.execute(
                        """UPDATE spool SET state='QUARANTINED',
                           quarantine_reason='max_retries', updated_at=? WHERE id=?""",
                        (now2, row_id),
                    )
                    db.execute(
                        "UPDATE spool_stats SET total_quarantine=total_quarantine+1 WHERE id=1"
                    )
                    logger.warning(
                        "event %s quarantined after %d attempts: %s",
                        event_id[:16], new_attempts, detail,
                    )
                else:
                    next_t = _next_attempt_time(new_attempts)
                    db.execute(
                        """UPDATE spool SET state='PENDING', next_attempt=?,
                           updated_at=? WHERE id=?""",
                        (next_t, now2, row_id),
                    )
                    db.execute(
                        "UPDATE spool_stats SET delivery_failures=delivery_failures+1 WHERE id=1"
                    )
                    logger.debug(
                        "event %s retry %d scheduled in %.0fs: %s",
                        event_id[:16], new_attempts, next_t - time.time(), detail,
                    )

    return len(rows)


def _recover_delivering(db: sqlite3.Connection) -> None:
    """On startup, reset DELIVERING events back to PENDING (crash recovery)."""
    with db:
        count = db.execute(
            "UPDATE spool SET state='PENDING', updated_at=? WHERE state='DELIVERING'",
            (time.time(),),
        ).rowcount
    if count:
        logger.info("recovered %d DELIVERING events back to PENDING on startup", count)


def _capacity_check(db: sqlite3.Connection) -> None:
    """Prune old DELIVERED events and checkpoint WAL to stay within capacity limits."""
    # Only prune DELIVERED — never touch PENDING or QUARANTINED automatically.
    count = db.execute("SELECT COUNT(*) FROM spool WHERE state='DELIVERED'").fetchone()[0]
    if count > cfg.max_events // 2:
        cutoff = time.time() - 86400  # keep at most 24h of delivered events
        with db:
            db.execute(
                "DELETE FROM spool WHERE state='DELIVERED' AND updated_at < ?", (cutoff,)
            )
        # Checkpoint WAL after pruning to reclaim disk space.
        # TRUNCATE blocks briefly but prevents unbounded WAL growth.
        try:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except Exception:
            pass
    # Warn if DB file (not WAL) is approaching the soft limit.
    db_size = _safe_file_size(cfg.db_path) or 0
    if db_size > cfg.max_bytes:
        logger.warning(
            "spool DB size %d bytes exceeds soft limit %d — "
            "consider increasing INTRIQO_SPOOL_MAX_BYTES or reducing retention",
            db_size, cfg.max_bytes,
        )
    # Warn if engine JSONL file is growing large.
    input_size = _safe_file_size(cfg.input_file) or 0
    if input_size > cfg.input_file_warn_bytes:
        logger.warning(
            "engine output file %s is %d bytes — "
            "rotate or truncate after the spool has delivered all events",
            cfg.input_file, input_size,
        )


# ---------------------------------------------------------------------------
# Health snapshot
# ---------------------------------------------------------------------------

def _safe_file_size(path: str) -> int | None:
    """Return file size in bytes, or None on any error."""
    try:
        return pathlib.Path(path).stat().st_size
    except OSError:
        return None


def _rotate_input_file(db: sqlite3.Connection) -> bool:
    """Rotate the input JSONL file when it is fully ingested and large.

    Phase 8.6A enforceable storage bound.  Rotation conditions:
      - input file size >= cfg.input_rotate_bytes
      - cursor (byte_pos) is at the current EOF (all bytes ingested)

    Rotation procedure (crash-safe):
      1. Confirm cursor is at EOF one more time under the lock.
      2. Rename the current file to <name>.rot-<unix_ts>.
      3. Create an empty new file at the original path (the engine's open
         with O_APPEND will recreate it automatically, but we do it
         explicitly so the tail does not see a gap).
      4. Reset the cursor to 0.

    If a crash occurs between 2 and 4 the cursor still points at the old
    EOF, but the file is now the new empty file, so the cursor is reset
    to 0 on the next cycle (pos > end triggers the existing reset logic).
    No events are lost because rotation only occurs when all bytes were
    already ingested into SQLite.

    Returns True if rotation occurred.
    """
    with _db_lock:
        input_path = pathlib.Path(cfg.input_file)
        if not input_path.is_file():
            return False
        size = input_path.stat().st_size
        if size < cfg.input_rotate_bytes:
            return False
        # Must be fully ingested
        row = db.execute("SELECT byte_pos FROM read_position WHERE id = 1").fetchone()
        pos = row[0] if row else 0
        if pos < size:
            return False  # not fully ingested yet

        rotated = f"{cfg.input_file}.rot-{int(time.time())}"
        try:
            os.rename(cfg.input_file, rotated)
            # Create fresh empty file
            open(cfg.input_file, "w").close()
            # Reset cursor
            with db:
                db.execute("UPDATE read_position SET byte_pos = 0 WHERE id = 1")
            logger.info("input file rotated: %s -> %s (size was %d bytes)",
                        cfg.input_file, rotated, size)
        except OSError as exc:
            logger.error("input rotation failed: %s", exc)
            return False

    # Clean up old rotated files (outside lock — filesystem op)
    try:
        parent = input_path.parent
        cutoff = time.time() - cfg.rotation_retention_seconds
        for old in parent.glob(input_path.name + ".rot-*"):
            try:
                if old.stat().st_mtime < cutoff:
                    old.unlink()
                    logger.info("deleted expired rotation: %s", old.name)
            except OSError:
                pass
    except Exception:
        pass
    return True


def _prune_expired_rotations() -> None:
    """Delete rotated input files older than rotation_retention_seconds."""
    try:
        parent = pathlib.Path(cfg.input_file).parent
        if not parent.is_dir():
            return
        cutoff = time.time() - cfg.rotation_retention_seconds
        for old in parent.glob(pathlib.Path(cfg.input_file).name + ".rot-*"):
            try:
                if old.stat().st_mtime < cutoff:
                    old.unlink()
            except OSError:
                pass
    except Exception:
        pass


def health_snapshot(db: sqlite3.Connection) -> dict[str, Any]:
    row = db.execute(
        "SELECT state, COUNT(*), MIN(created_at) FROM spool GROUP BY state"
    ).fetchall()
    stats = db.execute(
        "SELECT total_enqueued, total_delivered, total_quarantine, "
        "total_overflow, delivery_failures FROM spool_stats WHERE id=1"
    ).fetchone()

    state_map: dict[str, int] = {}
    oldest_pending: float | None = None
    for state, count, min_created in row:
        state_map[state] = count
        if state == "PENDING" and min_created:
            oldest_pending = min_created

    # Disk free space
    disk_free: int | None = None
    try:
        st = os.statvfs(cfg.db_path)
        disk_free = st.f_bavail * st.f_frsize
    except OSError:
        pass

    # DB file size
    db_size: int = _safe_file_size(cfg.db_path) or 0

    return {
        "pending": state_map.get("PENDING", 0),
        "delivering": state_map.get("DELIVERING", 0),
        "delivered": state_map.get("DELIVERED", 0),
        "quarantined": state_map.get("QUARANTINED", 0),
        "oldest_pending_age_seconds": (
            time.time() - oldest_pending if oldest_pending else None
        ),
        "total_enqueued": stats[0] if stats else 0,
        "total_delivered": stats[1] if stats else 0,
        "total_quarantine": stats[2] if stats else 0,
        "total_overflow": stats[3] if stats else 0,
        "delivery_failures": stats[4] if stats else 0,
        "disk_free_bytes": disk_free,
        "disk_pressure": disk_free is not None and disk_free < cfg.disk_free_min,
        "db_size_bytes": db_size,
        # Phase 8.5: add input file size and WAL size for storage bound monitoring
        "input_file_size_bytes": _safe_file_size(cfg.input_file),
        "wal_file_size_bytes": _safe_file_size(cfg.db_path + "-wal"),
        "input_file_warn": (
            (_safe_file_size(cfg.input_file) or 0) > cfg.input_file_warn_bytes
        ),
        "quarantine_warn": state_map.get("QUARANTINED", 0) > cfg.max_quarantine_warn,
    }


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def main() -> int:
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
    )

    # Ensure spool directory exists
    pathlib.Path(cfg.db_path).parent.mkdir(parents=True, exist_ok=True)

    # Status file path (read by the Control Plane readiness check)
    status_file = os.environ.get("INTRIQO_SPOOL_STATUS_FILE", "/run/intriqo/spool-status.json")

    def _write_status(db_conn: sqlite3.Connection) -> None:
        """Write the spool health snapshot as JSON for the API readiness check."""
        try:
            status_parent = pathlib.Path(status_file).parent
            status_parent.mkdir(parents=True, exist_ok=True)
            snap = health_snapshot(db_conn)
            tmp_fd, tmp_path = tempfile.mkstemp(dir=pathlib.Path(status_file).parent or ".")
            try:
                # Fix 4: mode 0644 so the API process (different UID) can read it.
                # Status files contain no secrets — only counters and timestamps.
                os.chmod(tmp_fd, 0o644)
                with os.fdopen(tmp_fd, "w") as f:
                    json.dump(snap, f)
                os.replace(tmp_path, status_file)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        except Exception:
            pass  # Status writing is best-effort; never affects delivery

    db = open_db(cfg.db_path)
    _recover_delivering(db)

    stop = False

    def _stop(sig: int, _frame: Any) -> None:
        nonlocal stop
        logger.info("received signal %d — stopping", sig)
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    logger.info(
        "spool starting: input=%s db=%s max_events=%d",
        cfg.input_file, cfg.db_path, cfg.max_events,
    )

    with httpx.Client(timeout=10.0) as client:
        cycle = 0
        disk_paused = False
        while not stop:
            # Phase 8.6A: disk-pressure gate — pause ingestion (not delivery)
            # when free space is below the configured threshold.  This prevents
            # the spool from filling the disk when delivery is failing.
            disk_free = _safe_file_size("/")  # not meaningful; use statvfs below
            try:
                st = os.statvfs(pathlib.Path(cfg.db_path).parent)
                actual_free = st.f_bavail * st.f_frsize
            except OSError:
                actual_free = None
            if actual_free is not None and actual_free < cfg.disk_free_min:
                if not disk_paused:
                    logger.error(
                        "disk pressure: %d bytes free < %d minimum — "
                        "pausing ingestion; delivery of already-spooled events continues",
                        actual_free, cfg.disk_free_min,
                    )
                disk_paused = True
            else:
                if disk_paused and actual_free is not None:
                    logger.info("disk space recovered: %d bytes — resuming ingestion", actual_free)
                disk_paused = False

            if not disk_paused:
                tail_input_file(db)
            deliver_pending(db, client)

            # Phase 8.6A: input rotation check (enforceable bound)
            _rotate_input_file(db)

            # Periodic capacity maintenance
            if cycle % 60 == 0:
                _capacity_check(db)
                _prune_expired_rotations()

            # Periodic health log (every 5 minutes) and status file write (every cycle)
            _write_status(db)
            if cycle % 600 == 0:
                snap = health_snapshot(db)
                logger.info(
                    "spool health: pending=%d delivered=%d quarantined=%d "
                    "overflow=%d disk_pressure=%s disk_paused=%s",
                    snap["pending"], snap["delivered"], snap["quarantined"],
                    snap["total_overflow"], snap["disk_pressure"], disk_paused,
                )

            cycle += 1
            time.sleep(cfg.tail_interval)

    logger.info("spool stopped")
    db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
