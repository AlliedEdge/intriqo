#!/usr/bin/env python3
"""Durable bounded event spool for the INTRIQO C++ IDS engine.

ARCHITECTURE
------------
The engine writes security events as JSONL to a file sink.  This service tails
that file, persists each event to a local SQLite database before acknowledging
it as "seen", and delivers each event to the Control Plane with bounded retry delay.

Separation of concerns:
  - Recovery begins at the complete JSONL record boundary.
  - This service owns the delivery-state machine: PENDING → DELIVERING →
    DELIVERED | QUARANTINED.
  - The Control Plane deduplicates by event_id, so safe at-least-once delivery
    is preserved across restarts.

DURABILITY BOUNDARY
-------------------
Complete newline-terminated records on retained local storage are replayable.
SQLite WAL FULL commits enqueue or reject records and their cursor together.
Transient delivery errors retry indefinitely with capped exponential backoff.
See docs/runtime-reliability.md for failure boundaries and operator recovery.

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
  INTRIQO_SPOOL_RETRY_MAX      Retry exponent ceiling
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
import fcntl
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
from datetime import datetime, timezone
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
    # Retired inputs remain readable until safely drained.
    input_rotate_bytes: int = int(os.environ.get(
        "INTRIQO_SPOOL_INPUT_ROTATE_BYTES", str(128 * 1024 * 1024)
    ))
    # How long rotated files are kept on disk (seconds). 0 = delete immediately
    # after rotation.  Default: 24h for forensic inspection.
    rotation_retention_seconds: int = int(os.environ.get(
        "INTRIQO_SPOOL_ROTATION_RETENTION_SECONDS", str(86400)
    ))
    # Hard cap on quarantined events.  When reached, the cursor pauses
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
CREATE TABLE IF NOT EXISTS input_offsets (
    inode INTEGER PRIMARY KEY,
    offset INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rejected_input (
    digest TEXT PRIMARY KEY,
    record BLOB NOT NULL,
    reason TEXT NOT NULL,
    created_at REAL NOT NULL
);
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
    db.execute("PRAGMA synchronous=FULL")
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
    except (OSError, UnicodeError) as exc:
        logger.warning("credential read failed: %s", type(exc).__name__)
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

    if code == 201:
        return DeliveryResult.DELIVERED, str(code)

    if code in (408, 429) or code >= 500:
        return DeliveryResult.TRANSIENT, str(code)

    if code in (401, 403):
        # Retry credential rotation immediately, otherwise use normal backoff.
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
                    if resp2.status_code == 201:
                        return DeliveryResult.DELIVERED, str(resp2.status_code)
                    if resp2.status_code in (401, 403):
                        return DeliveryResult.TRANSIENT, f"auth_{resp2.status_code}"
                    if resp2.status_code in (408, 429, 500, 502, 503, 504):
                        return DeliveryResult.TRANSIENT, str(resp2.status_code)
                except httpx.HTTPError:
                    logger.warning("credential retry interrupted")
        return DeliveryResult.TRANSIENT, f"auth_{code}"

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
    stamp = event.get("timestamp", "")
    try:
        instant = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if instant.tzinfo:
            stamp = instant.astimezone(timezone.utc).isoformat()
    except (AttributeError, OverflowError, ValueError):
        pass
    details = dict(event.get("details") or {})
    if event.get("event_type") in {"PORT_SCAN", "UDP_SCAN", "SYN_FLOOD"}:
        details.setdefault("detection_source", "DETERMINISTIC")
    canonical = {
        "event_id": event.get("event_id", ""),
        "event_type": event.get("event_type", ""),
        "severity": event.get("severity", ""),
        "source_address": event.get("source_address", ""),
        "destination_address": event.get("destination_address", ""),
        "timestamp": stamp,
        "description": event.get("description"),
        "details": details,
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
            # Can't read the stored event — retry after credential renewal
            return DeliveryResult.TRANSIENT, f"auth_{resp.status_code}_on_verify"
    except Exception:
        pass
    # Can't verify — treat as transient so the event is retried.
    return DeliveryResult.TRANSIENT, "409_unverified"


# ---------------------------------------------------------------------------
# Spool ingestion (read engine output file)
# ---------------------------------------------------------------------------

def _reject(db: sqlite3.Connection, line: bytes, reason: str) -> None:
    digest = hashlib.sha256(line).hexdigest()
    db.execute("INSERT OR IGNORE INTO rejected_input VALUES(?,?,?,?)",
               (digest, line, reason, time.time()))
    logger.error("retained invalid input sha256=%s reason=%s", digest, reason)


def _available(db: sqlite3.Connection) -> int:
    count, quarantined = db.execute(
        "SELECT count(*), count(*) FILTER (WHERE state='QUARANTINED') "
        "FROM spool WHERE state != 'DELIVERED'"
    ).fetchone()
    return 0 if quarantined >= cfg.max_quarantine_hard else max(0, cfg.max_events - count)


def _accept(db: sqlite3.Connection, line: bytes) -> int:
    """Return the number of new queue entries. Rejections have their own table."""
    try:
        payload = line.decode().strip()
        data = json.loads(payload)
    except (UnicodeError, ValueError, RecursionError, OverflowError):
        _reject(db, line, "invalid_json")
        return 0
    if not isinstance(data, dict) or not isinstance(data.get("event_id"), str) or not data["event_id"].strip():
        _reject(db, line, "invalid_event_id")
        return 0
    try:
        data["event_id"].encode()
    except UnicodeError:
        _reject(db, line, "invalid_event_id")
        return 0
    event_id = data["event_id"]
    digest = _content_hash(payload)
    existing = db.execute("SELECT content_hash, payload FROM spool WHERE event_id=?", (event_id,)).fetchone()
    if existing:
        previous_digest, previous_payload = existing
        if previous_digest != digest:
            if json.dumps(json.loads(previous_payload), sort_keys=True) != json.dumps(data, sort_keys=True):
                _reject(db, line, "same_id_different_payload")
        return 0

    now = time.time()
    db.execute("INSERT INTO spool(event_id,content_hash,payload,created_at,updated_at) VALUES(?,?,?,?,?)",
               (event_id, digest, payload, now, now))
    db.execute("UPDATE spool_stats SET total_enqueued=total_enqueued+1 WHERE id=1")
    return 1


def _pause(db: sqlite3.Connection) -> bool:
    db.execute("UPDATE spool_stats SET total_overflow=total_overflow+1 WHERE id=1")
    logger.warning("backpressure: cursor held until spool capacity recovers")
    return False


def _ingest_line(db: sqlite3.Connection, line: bytes) -> bool:
    with _db_lock, db:
        db.execute("BEGIN IMMEDIATE")
        if not _available(db):
            return _pause(db)
        _accept(db, line)
        return True


def _offset(db: sqlite3.Connection, inode: int) -> int:
    row = db.execute("SELECT offset FROM input_offsets WHERE inode=?", (inode,)).fetchone()
    return row[0] if row else 0


def tail_input_file(db: sqlite3.Connection) -> int:
    """Single reader. A rename keeps the old inode and its committed offset."""
    active = pathlib.Path(cfg.input_file)
    total = 0
    for path in [*sorted(active.parent.glob(active.name + ".rot-*")), active]:
        try:
            source = path.open("rb")
        except FileNotFoundError:
            if path == active:
                continue
            raise
        with source, _db_lock, db:
            stat = os.fstat(source.fileno())
            pos = _offset(db, stat.st_ino)
            if stat.st_size < pos:
                logger.error("unexpected truncation of %s, replaying from start", path)
                pos = 0
            source.seek(pos)
            if pos == stat.st_size:
                continue
            db.execute("BEGIN IMMEDIATE")
            available = _available(db)
            for line in source:
                if not available:
                    _pause(db)
                    break
                if line.endswith(b"\n"):
                    available -= _accept(db, line)
                else:
                    # A writer may still finish an append to a renamed inode.
                    if (path == active or not _exclude_writer(source)
                            or source.tell() != os.fstat(source.fileno()).st_size):
                        logger.debug("waiting for newline at byte %d of %s", pos, path)
                        break
                    _reject(db, line, "incomplete_retired_record")
                pos += len(line)
                total += 1
                if total >= 500:
                    break
            db.execute("INSERT OR REPLACE INTO input_offsets VALUES(?,?)", (stat.st_ino, pos))
            if path == active:
                db.execute("UPDATE read_position SET byte_pos=? WHERE id=1", (pos,))
            if pos < stat.st_size or total >= 500:
                break
    return total


# Delivery loop
# ---------------------------------------------------------------------------

def _next_attempt_time(attempts: int) -> float:
    backoff = min(cfg.retry_base * (2 ** min(attempts, cfg.retry_max, 30)), cfg.retry_max_wait)
    return time.time() + backoff


def deliver_pending(db: sqlite3.Connection, client: httpx.Client) -> int:
    """Deliver PENDING events due for a retry attempt. Returns events processed."""
    now = time.time()
    rows = db.execute(
        """SELECT id, event_id, content_hash, payload, attempts
           FROM spool
           WHERE state = 'PENDING' AND next_attempt <= ?
           ORDER BY updated_at, id LIMIT 100""",
        (now,),
    ).fetchall()

    started = time.monotonic()
    processed = 0
    for row_id, event_id, chash, payload, attempts in rows:
        if time.monotonic() - started > 4:
            break
        processed += 1
        with _db_lock:
            # Mark as DELIVERING (crash-safe — we'll recover DELIVERING on restart)
            with db:
                db.execute(
                    "UPDATE spool SET state='DELIVERING', attempts=attempts+1, updated_at=? WHERE id=?",
                    (time.time(), row_id),
                )

        result, detail = _deliver_one(client, payload, event_id, chash)

        with _db_lock, db:
            db.execute("BEGIN IMMEDIATE")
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
                next_t = _next_attempt_time(new_attempts)
                db.execute(
                    "UPDATE spool SET state='PENDING', next_attempt=?, updated_at=? WHERE id=?",
                    (next_t, now2, row_id),
                )
                db.execute("UPDATE spool_stats SET delivery_failures=delivery_failures+1 WHERE id=1")
                logger.warning("retry %d scheduled in %.0fs: %s", new_attempts, next_t - now2, detail)
                # Avoid spending hundreds of seconds retrying an unavailable service.
                break

    return processed


def _recover_delivering(db: sqlite3.Connection) -> None:
    """Requeue interrupted deliveries and transient quarantines from RC6."""
    with db:
        count = db.execute(
            """UPDATE spool SET state='PENDING', next_attempt=0, updated_at=?, quarantine_reason=NULL
               WHERE state='DELIVERING' OR
                     (state='QUARANTINED' AND (quarantine_reason='max_retries' OR
                                              quarantine_reason GLOB 'permanent:auth_*'))""",
            (time.time(),),
        ).rowcount
    if count:
        logger.info("recovered %d interrupted or transient deliveries", count)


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
            "input backlog %s is %d bytes, check delivery and free space",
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


def _ensure_active_input() -> None:
    try:
        pathlib.Path(cfg.input_file).touch(mode=0o660, exist_ok=False)
    except FileExistsError:
        pass


def _rotate_input_file(db: sqlite3.Connection) -> bool:
    """The engine opens with O_APPEND for each submission. Never truncate."""
    path = pathlib.Path(cfg.input_file)
    with _db_lock:
        if not path.exists():
            return False
        stat = path.stat()
        if stat.st_size < cfg.input_rotate_bytes or _offset(db, stat.st_ino) != stat.st_size:
            return False
        retired = path.with_name(f"{path.name}.rot-{time.time_ns()}")
        os.rename(path, retired)
        # The engine may already have recreated the pathname. Never open with O_TRUNC.
        _ensure_active_input()
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        db.execute("UPDATE read_position SET byte_pos=0 WHERE id=1")
        return True


def _exclude_writer(source) -> bool:
    # Linux refuses a read lease if any writer still has this inode open.
    # The engine opens the active pathname for each append.
    try:
        fcntl.fcntl(source, fcntl.F_SETLEASE, fcntl.F_RDLCK)
    except OSError:
        return False
    return True


def _prune_expired_rotations(db: sqlite3.Connection) -> None:
    """Only remove drained segments after proving no outstanding writer exists."""
    active = pathlib.Path(cfg.input_file)
    cutoff = time.time() - cfg.rotation_retention_seconds
    for path in active.parent.glob(active.name + ".rot-*"):
        if path.stat().st_mtime >= cutoff:
            continue
        with path.open("rb") as retired:
            if not _exclude_writer(retired):
                logger.warning("retaining %s: cannot exclude active writer", path)
                continue
            stat = os.fstat(retired.fileno())
            if _offset(db, stat.st_ino) != stat.st_size:
                continue
            db.execute("DELETE FROM input_offsets WHERE inode=?", (stat.st_ino,))
            path.unlink()


def _free_space() -> int | None:
    try:
        filesystems = [os.statvfs(pathlib.Path(path).parent) for path in (cfg.db_path, cfg.input_file)]
        return min(fs.f_bavail * fs.f_frsize for fs in filesystems)
    except OSError:
        return None


def _input_backlog(db: sqlite3.Connection) -> tuple[int, bool]:
    active = pathlib.Path(cfg.input_file)
    backlog = 0
    stalled = False
    now = time.time()
    for path in [active, *active.parent.glob(active.name + ".rot-*")]:
        try:
            stat = path.stat()
        except FileNotFoundError:
            continue
        unread = max(0, stat.st_size - _offset(db, stat.st_ino))
        backlog += unread
        stalled |= unread > 0 and now - stat.st_mtime > 30
    return backlog, stalled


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

    disk_free = _free_space()
    input_backlog, input_stalled = _input_backlog(db)

    # DB file size
    db_size: int = _safe_file_size(cfg.db_path) or 0

    pending = state_map.get("PENDING", 0)
    quarantine = state_map.get("QUARANTINED", 0)
    rejected = db.execute("SELECT count(*) FROM rejected_input").fetchone()[0]
    retrying = db.execute("SELECT count(*) FROM spool WHERE state='PENDING' AND attempts>0").fetchone()[0]
    return {
        "rejected_input": rejected,
        "input_backlog_bytes": input_backlog,
        "input_stalled": input_stalled,
        "retrying": retrying,
        "backpressure": pending + quarantine >= cfg.max_events or quarantine >= cfg.max_quarantine_hard,
        "pending": pending,
        "delivering": state_map.get("DELIVERING", 0),
        "delivered": state_map.get("DELIVERED", 0),
        "quarantined": quarantine,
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
            input_backlog > cfg.input_file_warn_bytes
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
            snap["blocked"] = disk_paused
            snap["transport_ok"] = transport_ok
            snap["state"] = "degraded" if (
                not transport_ok or disk_paused or snap["backpressure"] or snap["quarantined"] or snap["retrying"]
                or snap["rejected_input"] or snap["input_file_warn"] or snap["input_stalled"]
                or (snap["oldest_pending_age_seconds"] or 0) > 30
            ) else "ready"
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
            logger.exception("cannot publish spool health")

    db = open_db(cfg.db_path)
    _ensure_active_input()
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

    logging.getLogger("httpx").setLevel(logging.WARNING)
    with httpx.Client(timeout=5.0) as client:
        transport_ok = True
        next_probe = 0.0
        cycle = 0
        disk_paused = False
        while not stop:
            # Phase 8.6A: disk-pressure gate — pause ingestion (not delivery)
            # when free space is below the configured threshold.  This prevents
            # the spool from filling the disk when delivery is failing.
            actual_free = _free_space()
            if actual_free is None:
                disk_paused = True
            elif actual_free < cfg.disk_free_min:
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
                try:
                    _ensure_active_input()
                    tail_input_file(db)
                except (sqlite3.Error, OSError):
                    logger.exception("input stalled, retrying from committed cursor")
                    disk_paused = True
            if os.environ.get("INTRIQO_TRANSPORT_PROBE") and time.monotonic() >= next_probe:
                try:
                    response = client.get(cfg.base_url + "/api/v1/installed/transport",
                                          headers=_auth_headers(), timeout=2)
                    transport_ok = response.status_code == 204
                except httpx.HTTPError:
                    transport_ok = False
                next_probe = time.monotonic() + 4
            deliver_pending(db, client)

            # Rotate drained active files and keep tailing retired inodes.
            if not disk_paused:
                try:
                    _rotate_input_file(db)
                except OSError:
                    disk_paused = True
                    logger.exception("rotation failed, retaining both input paths")

            # Periodic capacity maintenance
            if cycle % 60 == 0:
                _capacity_check(db)
                try:
                    _prune_expired_rotations(db)
                except OSError:
                    logger.exception("cannot prune retired input")
                    disk_paused = True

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
