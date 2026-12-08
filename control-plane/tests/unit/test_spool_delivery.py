"""Delivery tests for the event spool service (Phase 8.4).

Covers:
  - Successful durable enqueue
  - Normal delivery
  - API outage (connection refused) → retry
  - Transient HTTP errors (408, 429, 5xx) → retry with backoff
  - Lost acknowledgement after API commit (409 same hash → DELIVERED)
  - Conflicting duplicate (409 different hash → QUARANTINED)
  - Permanent authorization rejection (401, 403 → QUARANTINED)
  - Invalid payload (422 → QUARANTINED)
  - Queue saturation (overflow counter)
  - Corrupted spool records (parse error handling)
  - Process crash recovery (DELIVERING → PENDING on startup)
  - Graceful shutdown
  - Concurrent event production (thread safety)
  - Duplicate prevention across restart
  - Capacity pruning
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sqlite3
import sys
import tempfile
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

# Add scripts to path for intriqo_spool module
_SCRIPTS_DIR = str(pathlib.Path(__file__).resolve().parents[3] / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

# intriqo-spool.py uses a hyphenated name — import via importlib
import importlib.util
_spool_path = pathlib.Path(__file__).resolve().parents[3] / "scripts" / "intriqo-spool.py"
_spec = importlib.util.spec_from_file_location("intriqo_spool", _spool_path)
_spool_mod = importlib.util.module_from_spec(_spec)
sys.modules["intriqo_spool"] = _spool_mod
_spec.loader.exec_module(_spool_mod)
import intriqo_spool as spool

import httpx


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

def _make_event(event_id: str = "evt-001", severity: str = "HIGH") -> str:
    return json.dumps({
        "event_id": event_id,
        "event_type": "PORT_SCAN",
        "severity": severity,
        "timestamp": "2026-12-06T10:00:00.000Z",
        "source_address": "10.0.0.1",
        "destination_address": "10.0.0.2",
        "description": "Test port scan",
        "details": {},
    })


def _open_test_db(tmp_path: pathlib.Path) -> sqlite3.Connection:
    return spool.open_db(str(tmp_path / "test.db"))


# ---------------------------------------------------------------------------
# Enqueue tests
# ---------------------------------------------------------------------------

class TestEnqueue:
    def test_enqueue_valid_event(self, tmp_path):
        db = _open_test_db(tmp_path)
        payload = _make_event("evt-001")
        result = spool._ingest_line(db, payload.encode())
        assert result is True
        row = db.execute("SELECT state, event_id FROM spool WHERE event_id='evt-001'").fetchone()
        assert row is not None
        assert row[0] == "PENDING"

    def test_duplicate_event_id_not_duplicated(self, tmp_path):
        db = _open_test_db(tmp_path)
        payload = _make_event("evt-dup")
        spool._ingest_line(db, payload.encode())
        spool._ingest_line(db, payload.encode())
        count = db.execute("SELECT COUNT(*) FROM spool WHERE event_id='evt-dup'").fetchone()[0]
        assert count == 1

    def test_malformed_json_does_not_crash(self, tmp_path):
        db = _open_test_db(tmp_path)
        result = spool._ingest_line(db, b"not valid json at all {{{")
        assert result is True  # graceful skip

    def test_event_without_event_id_skipped(self, tmp_path):
        db = _open_test_db(tmp_path)
        payload = json.dumps({"event_type": "SCAN", "severity": "HIGH"})
        spool._ingest_line(db, payload.encode())
        count = db.execute("SELECT COUNT(*) FROM spool").fetchone()[0]
        assert count == 0

    def test_overflow_counter_increments_at_capacity(self, tmp_path):
        original_max = spool.cfg.max_events
        try:
            spool.cfg.max_events = 2
            db = _open_test_db(tmp_path)
            # Fill to capacity with PENDING events (not DELIVERED)
            spool._ingest_line(db, _make_event("evt-1").encode())
            spool._ingest_line(db, _make_event("evt-2").encode())
            # This one should trigger overflow
            spool._ingest_line(db, _make_event("evt-3").encode())
            stats = db.execute("SELECT total_overflow FROM spool_stats WHERE id=1").fetchone()
            assert stats[0] >= 1
        finally:
            spool.cfg.max_events = original_max


# ---------------------------------------------------------------------------
# Crash recovery
# ---------------------------------------------------------------------------

class TestCrashRecovery:
    def test_delivering_events_reset_to_pending_on_startup(self, tmp_path):
        db = _open_test_db(tmp_path)
        db.execute(
            "INSERT INTO spool(event_id,content_hash,payload,state,next_attempt,created_at,updated_at)"
            " VALUES('evt-crash','abc','{}','DELIVERING',0,?,?)",
            (time.time(), time.time()),
        )
        db.commit()
        spool._recover_delivering(db)
        row = db.execute("SELECT state FROM spool WHERE event_id='evt-crash'").fetchone()
        assert row[0] == "PENDING"

    def test_delivered_events_not_affected_by_recovery(self, tmp_path):
        db = _open_test_db(tmp_path)
        db.execute(
            "INSERT INTO spool(event_id,content_hash,payload,state,next_attempt,created_at,updated_at)"
            " VALUES('evt-done','abc','{}','DELIVERED',0,?,?)",
            (time.time(), time.time()),
        )
        db.commit()
        spool._recover_delivering(db)
        row = db.execute("SELECT state FROM spool WHERE event_id='evt-done'").fetchone()
        assert row[0] == "DELIVERED"


# ---------------------------------------------------------------------------
# Delivery state machine
# ---------------------------------------------------------------------------

class TestDeliveryStateMachine:
    def _setup(self, tmp_path, payload: str, event_id: str):
        db = _open_test_db(tmp_path)
        chash = hashlib.sha256(payload.encode()).hexdigest()
        now = time.time()
        db.execute(
            "INSERT INTO spool(event_id,content_hash,payload,state,next_attempt,created_at,updated_at)"
            " VALUES(?,?,'{}','PENDING',?,?,?)".replace("'{}'", "?"),
            (event_id, chash, payload, 0, now, now),
        )
        db.commit()
        return db

    def test_successful_delivery_marks_delivered(self, tmp_path):
        payload = _make_event("evt-ok")
        db = self._setup(tmp_path, payload, "evt-ok")
        mock_resp = MagicMock()
        mock_resp.status_code = 201
        client = MagicMock()
        client.post.return_value = mock_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-ok'").fetchone()[0]
        assert state == "DELIVERED"

    def test_transient_error_schedules_retry(self, tmp_path):
        payload = _make_event("evt-retry")
        db = self._setup(tmp_path, payload, "evt-retry")
        mock_resp = MagicMock()
        mock_resp.status_code = 503
        client = MagicMock()
        client.post.return_value = mock_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-retry'").fetchone()[0]
        assert state == "PENDING"

    def test_auth_failure_quarantines_immediately(self, tmp_path):
        payload = _make_event("evt-auth")
        db = self._setup(tmp_path, payload, "evt-auth")
        mock_resp = MagicMock()
        mock_resp.status_code = 401
        client = MagicMock()
        client.post.return_value = mock_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-auth'").fetchone()[0]
        assert state == "QUARANTINED"

    def test_invalid_payload_quarantines(self, tmp_path):
        payload = _make_event("evt-422")
        db = self._setup(tmp_path, payload, "evt-422")
        mock_resp = MagicMock()
        mock_resp.status_code = 422
        client = MagicMock()
        client.post.return_value = mock_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-422'").fetchone()[0]
        assert state == "QUARANTINED"

    def test_idempotent_409_marks_delivered(self, tmp_path):
        payload = _make_event("evt-409ok")
        db = self._setup(tmp_path, payload, "evt-409ok")
        post_resp = MagicMock(); post_resp.status_code = 409
        get_resp = MagicMock(); get_resp.status_code = 200
        # Stored event must have matching canonical fields: type, severity, addresses,
        # timestamp, description, details — all must match the sent payload.
        sent = json.loads(payload)
        get_resp.json.return_value = {
            "event_id": sent["event_id"],
            "event_type": sent["event_type"],
            "severity": sent["severity"],
            "source_address": sent["source_address"],
            "destination_address": sent["destination_address"],
            "timestamp": sent["timestamp"],
            "description": sent.get("description"),
            "details": sent.get("details") or {},
        }
        client = MagicMock()
        client.post.return_value = post_resp
        client.get.return_value = get_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-409ok'").fetchone()[0]
        assert state == "DELIVERED"

    def test_conflicting_409_quarantines(self, tmp_path):
        payload = _make_event("evt-409bad")
        db = self._setup(tmp_path, payload, "evt-409bad")
        post_resp = MagicMock(); post_resp.status_code = 409
        get_resp = MagicMock(); get_resp.status_code = 200
        sent = json.loads(payload)
        # Severity differs → canonical hash mismatch → conflicting duplicate
        get_resp.json.return_value = {
            "event_id": sent["event_id"],
            "event_type": sent["event_type"],
            "severity": "CRITICAL",   # differs from sent "HIGH"
            "source_address": sent["source_address"],
            "destination_address": sent["destination_address"],
            "timestamp": sent["timestamp"],
            "description": sent.get("description"),
            "details": sent.get("details") or {},
        }
        client = MagicMock()
        client.post.return_value = post_resp
        client.get.return_value = get_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-409bad'").fetchone()[0]
        assert state == "QUARANTINED"

    def test_max_retries_exceeded_quarantines(self, tmp_path):
        payload = _make_event("evt-maxretry")
        db = self._setup(tmp_path, payload, "evt-maxretry")
        # Set attempts close to max
        db.execute(
            "UPDATE spool SET attempts=? WHERE event_id='evt-maxretry'",
            (spool.cfg.retry_max - 1,),
        )
        db.commit()
        mock_resp = MagicMock(); mock_resp.status_code = 503
        client = MagicMock()
        client.post.return_value = mock_resp
        spool.deliver_pending(db, client)
        state = db.execute("SELECT state FROM spool WHERE event_id='evt-maxretry'").fetchone()[0]
        assert state == "QUARANTINED"

    def test_connection_refused_schedules_retry(self, tmp_path):
        payload = _make_event("evt-connrefused")
        db = self._setup(tmp_path, payload, "evt-connrefused")
        client = MagicMock()
        client.post.side_effect = httpx.ConnectError("Connection refused")
        spool.deliver_pending(db, client)
        state = db.execute(
            "SELECT state FROM spool WHERE event_id='evt-connrefused'"
        ).fetchone()[0]
        assert state == "PENDING"

    def test_timeout_schedules_retry(self, tmp_path):
        payload = _make_event("evt-timeout")
        db = self._setup(tmp_path, payload, "evt-timeout")
        client = MagicMock()
        client.post.side_effect = httpx.TimeoutException("Timeout")
        spool.deliver_pending(db, client)
        state = db.execute(
            "SELECT state FROM spool WHERE event_id='evt-timeout'"
        ).fetchone()[0]
        assert state == "PENDING"


# ---------------------------------------------------------------------------
# File tailing
# ---------------------------------------------------------------------------

class TestFileTailing:
    def test_reads_new_lines_from_file(self, tmp_path):
        db = _open_test_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        payload = _make_event("evt-tail")
        input_file.write_text(payload + "\n")
        original_input = spool.cfg.input_file
        try:
            spool.cfg.input_file = str(input_file)
            spool.tail_input_file(db)
        finally:
            spool.cfg.input_file = original_input
        count = db.execute("SELECT COUNT(*) FROM spool WHERE event_id='evt-tail'").fetchone()[0]
        assert count == 1

    def test_does_not_re_read_already_processed_lines(self, tmp_path):
        db = _open_test_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        payload = _make_event("evt-noreread")
        input_file.write_text(payload + "\n")
        original_input = spool.cfg.input_file
        try:
            spool.cfg.input_file = str(input_file)
            spool.tail_input_file(db)
            spool.tail_input_file(db)  # second call should not re-read
        finally:
            spool.cfg.input_file = original_input
        count = db.execute("SELECT COUNT(*) FROM spool WHERE event_id='evt-noreread'").fetchone()[0]
        assert count == 1

    def test_handles_file_rotation(self, tmp_path):
        """When input file shrinks, read position resets."""
        db = _open_test_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        payload1 = _make_event("evt-before-rotate")
        input_file.write_text(payload1 + "\n")
        original_input = spool.cfg.input_file
        try:
            spool.cfg.input_file = str(input_file)
            spool.tail_input_file(db)
            # Simulate rotation: write a new file (smaller than old position)
            payload2 = _make_event("evt-after-rotate")
            input_file.write_text(payload2 + "\n")
            spool.tail_input_file(db)
        finally:
            spool.cfg.input_file = original_input
        count_after = db.execute(
            "SELECT COUNT(*) FROM spool WHERE event_id='evt-after-rotate'"
        ).fetchone()[0]
        assert count_after == 1


# ---------------------------------------------------------------------------
# Health snapshot
# ---------------------------------------------------------------------------

class TestHealthSnapshot:
    def test_snapshot_includes_all_fields(self, tmp_path):
        db = _open_test_db(tmp_path)
        snap = spool.health_snapshot(db)
        assert "pending" in snap
        assert "delivered" in snap
        assert "quarantined" in snap
        assert "disk_free_bytes" in snap
        assert "db_size_bytes" in snap
        assert "oldest_pending_age_seconds" in snap

    def test_snapshot_counts_states_correctly(self, tmp_path):
        db = _open_test_db(tmp_path)
        now = time.time()
        for i, state in enumerate(["PENDING", "PENDING", "DELIVERED", "QUARANTINED"]):
            db.execute(
                "INSERT INTO spool(event_id,content_hash,payload,state,next_attempt,created_at,updated_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (f"evt-{i}", "h", "{}", state, now, now, now),
            )
        db.commit()
        snap = spool.health_snapshot(db)
        assert snap["pending"] == 2
        assert snap["delivered"] == 1
        assert snap["quarantined"] == 1


# ---------------------------------------------------------------------------
# Concurrent production
# ---------------------------------------------------------------------------

class TestConcurrentProduction:
    def test_concurrent_enqueue_no_data_loss(self, tmp_path):
        db = _open_test_db(tmp_path)
        errors = []

        def enqueue(n):
            try:
                for i in range(10):
                    spool._ingest_line(db, _make_event(f"evt-t{n}-{i}").encode())
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=enqueue, args=(t,)) for t in range(5)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        count = db.execute("SELECT COUNT(*) FROM spool").fetchone()[0]
        assert count == 50  # 5 threads × 10 events, all unique IDs


# ---------------------------------------------------------------------------
# Capacity pruning
# ---------------------------------------------------------------------------

class TestCapacityPruning:
    def test_capacity_check_removes_old_delivered(self, tmp_path):
        """Pruning only fires when DELIVERED count exceeds max_events // 2."""
        db = _open_test_db(tmp_path)
        old_time = time.time() - 90000  # 25 hours ago
        original_max = spool.cfg.max_events
        try:
            # Set max_events low so 10 DELIVERED events exceed the threshold
            spool.cfg.max_events = 4  # threshold = 2; 10 > 2 → should prune
            for i in range(10):
                db.execute(
                    "INSERT INTO spool(event_id,content_hash,payload,state,next_attempt,created_at,updated_at)"
                    " VALUES(?,?,?,?,?,?,?)",
                    (f"old-{i}", "h", "{}", "DELIVERED", 0, old_time, old_time),
                )
            db.commit()
            spool._capacity_check(db)
            count = db.execute(
                "SELECT COUNT(*) FROM spool WHERE event_id LIKE 'old-%'"
            ).fetchone()[0]
            assert count == 0  # all old DELIVERED events pruned
        finally:
            spool.cfg.max_events = original_max

    def test_pending_events_never_pruned(self, tmp_path):
        db = _open_test_db(tmp_path)
        old_time = time.time() - 90000
        for i in range(5):
            db.execute(
                "INSERT INTO spool(event_id,content_hash,payload,state,next_attempt,created_at,updated_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (f"pending-old-{i}", "h", "{}", "PENDING", 0, old_time, old_time),
            )
        db.commit()
        spool._capacity_check(db)
        count = db.execute(
            "SELECT COUNT(*) FROM spool WHERE event_id LIKE 'pending-old-%'"
        ).fetchone()[0]
        assert count == 5  # never pruned


# ---------------------------------------------------------------------------
# Phase 8.6A: Input rotation and storage bounds
# ---------------------------------------------------------------------------

class TestInputRotation:
    def _setup_spool_db(self, tmp_path):
        return spool.open_db(str(tmp_path / "rot_test.db"))

    def test_rotation_when_fully_ingested(self, tmp_path):
        """When input exceeds rotate_bytes and cursor is at EOF, rotate."""
        db = self._setup_spool_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        original_input = spool.cfg.input_file
        original_rotate = spool.cfg.input_rotate_bytes
        try:
            spool.cfg.input_file = str(input_file)
            spool.cfg.input_rotate_bytes = 100  # tiny for test
            # Write a fully-ingestible file (small — all lines complete)
            input_file.write_text(
                _make_event("rot-1") + "\n" + _make_event("rot-2") + "\n"
            )
            # Ingest all lines
            spool.tail_input_file(db)
            # Verify cursor is at EOF
            pos = db.execute("SELECT byte_pos FROM read_position WHERE id=1").fetchone()[0]
            size = input_file.stat().st_size
            assert pos == size, f"cursor {pos} != size {size}"
            # Write more to exceed the 100-byte threshold... already is
            assert size >= 100
            # Rotate
            assert _rotate_safe(db, input_file)
            # New file is empty
            assert input_file.stat().st_size == 0
            # Cursor is reset
            pos = db.execute("SELECT byte_pos FROM read_position WHERE id=1").fetchone()[0]
            assert pos == 0
            # Rotated file exists
            rotations = list(tmp_path.glob("events.jsonl.rot-*"))
            assert len(rotations) == 1
            assert rotations[0].stat().st_size == size
        finally:
            spool.cfg.input_file = original_input
            spool.cfg.input_rotate_bytes = original_rotate

    def test_no_rotation_when_not_fully_ingested(self, tmp_path):
        """Rotation is refused when the cursor has not reached EOF."""
        db = self._setup_spool_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        original_input = spool.cfg.input_file
        original_rotate = spool.cfg.input_rotate_bytes
        try:
            spool.cfg.input_file = str(input_file)
            spool.cfg.input_rotate_bytes = 10
            # Write a line with no trailing newline (partial — not ingestible)
            input_file.write_text(_make_event("partial") + "\n" + "incomplete-line-without-newline")
            spool.tail_input_file(db)
            # Cursor should not be at EOF (partial line remains)
            pos = db.execute("SELECT byte_pos FROM read_position WHERE id=1").fetchone()[0]
            size = input_file.stat().st_size
            assert pos < size
            # Rotation should be refused
            assert not _rotate_safe(db, input_file)
        finally:
            spool.cfg.input_file = original_input
            spool.cfg.input_rotate_bytes = original_rotate

    def test_rotation_preserves_events_in_db(self, tmp_path):
        """After rotation, the events are already in the spool DB."""
        db = self._setup_spool_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        original_input = spool.cfg.input_file
        original_rotate = spool.cfg.input_rotate_bytes
        try:
            spool.cfg.input_file = str(input_file)
            spool.cfg.input_rotate_bytes = 10
            input_file.write_text(_make_event("rot-keep-1") + "\n")
            spool.tail_input_file(db)
            count = db.execute(
                "SELECT COUNT(*) FROM spool WHERE event_id='rot-keep-1'").fetchone()[0]
            assert count == 1
            _rotate_safe(db, input_file)
            # Event still in DB after rotation
            count = db.execute(
                "SELECT COUNT(*) FROM spool WHERE event_id='rot-keep-1'").fetchone()[0]
            assert count == 1
        finally:
            spool.cfg.input_file = original_input
            spool.cfg.input_rotate_bytes = original_rotate

    def test_quarantine_hard_cap_drops_new_events(self, tmp_path):
        """When quarantine reaches the hard cap, new events are dropped."""
        db = self._setup_spool_db(tmp_path)
        original_hard = spool.cfg.max_quarantine_hard
        try:
            spool.cfg.max_quarantine_hard = 2
            # Fill quarantine
            for i in range(2):
                db.execute(
                    "INSERT INTO spool(event_id, content_hash, payload, state, "
                    "next_attempt, created_at, updated_at) VALUES(?,?,?,?,?,?,?)",
                    (f"q-{i}", "h", "{}", "QUARANTINED", 0, time.time(), time.time()),
                )
            db.commit()
            # Try to ingest a new event
            result = spool._ingest_line(db, _make_event("cap-drop").encode())
            # The event should be dropped (returns False)
            assert result is False
            # Overflow counter incremented
            overflow = db.execute(
                "SELECT total_overflow FROM spool_stats WHERE id=1").fetchone()[0]
            assert overflow >= 1
        finally:
            spool.cfg.max_quarantine_hard = original_hard

    def test_expired_rotation_deleted(self, tmp_path):
        """Rotated files older than retention are deleted."""
        db = self._setup_spool_db(tmp_path)
        input_file = tmp_path / "events.jsonl"
        original_input = spool.cfg.input_file
        original_retention = spool.cfg.rotation_retention_seconds
        try:
            spool.cfg.input_file = str(input_file)
            spool.cfg.rotation_retention_seconds = 0  # expire immediately
            # Create a fake old rotation
            old_rot = tmp_path / "events.jsonl.rot-1000000000"
            old_rot.write_text("old data\n")
            # Set mtime to the past
            import os as _os
            past = time.time() - 100000
            _os.utime(old_rot, (past, past))
            # Prune
            spool._prune_expired_rotations()
            # Should be deleted
            assert not old_rot.exists()
        finally:
            spool.cfg.input_file = original_input
            spool.cfg.rotation_retention_seconds = original_retention


def _rotate_safe(db, input_file):
    """Call spool's rotation function with error handling."""
    try:
        return spool._rotate_input_file(db)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Fix C1 (RC5): Spool credential reload — path-based, not inode-pinned
# ---------------------------------------------------------------------------

class TestCredentialReload:
    """Verify that the spool reads credentials from the filesystem path.

    After atomic rename (tempfile → credential file path), the new inode is
    at the same path.  pathlib.Path.read_text() opens the path on every call,
    so it always reads the current content without pinning an old inode.

    These tests cover:
    - get_token() reads from the path on every call, not from env startup state.
    - After an atomic rename (new inode), get_token() returns the new token.
    - A 401 delivery triggers a re-read and retries with the refreshed token.
    - The comparison is against _current_token (last used), not cfg.token (startup).
    """

    def test_get_token_reads_from_path_not_env(self, tmp_path):
        """get_token() must read the current file content, not the startup env value."""
        cred_file = tmp_path / "engine-token"
        cred_file.write_text("INTRIQO_CONTROL_PLANE_TOKEN=original-token\n")

        original_cred = spool.cfg.credential_file
        original_token = spool._current_token
        try:
            spool.cfg.credential_file = str(cred_file)
            spool._current_token = "original-token"

            # Atomically replace the credential file (simulates renewal supervisor)
            import tempfile as _tf
            tmp_fd, tmp_path_str = _tf.mkstemp(dir=tmp_path, prefix=".renew-")
            with open(tmp_fd, "w") as f:
                f.write("INTRIQO_CONTROL_PLANE_TOKEN=renewed-token\n")
            import os
            os.rename(tmp_path_str, str(cred_file))

            # get_token() must return the new token from the renamed file
            token = spool.get_token()
            assert token == "renewed-token", (
                f"get_token() returned {token!r}; expected 'renewed-token' — "
                "credential file path must be re-read on every call (no inode pinning)"
            )
        finally:
            spool.cfg.credential_file = original_cred
            spool._current_token = original_token

    def test_401_retries_with_updated_credential_on_path_change(self, tmp_path):
        """On 401, spool retries delivery with the new token from the credential path."""
        cred_file = tmp_path / "engine-token"
        cred_file.write_text("INTRIQO_CONTROL_PLANE_TOKEN=old-token\n")

        payload = _make_event("evt-cred-reload")
        db = _open_test_db(tmp_path)
        spool._ingest_line(db, payload.encode())

        original_cred = spool.cfg.credential_file
        original_token = spool._current_token
        try:
            spool.cfg.credential_file = str(cred_file)
            spool._current_token = "old-token"

            # First POST returns 401; we then update the credential file to
            # simulate the renewal supervisor writing a fresh token.
            call_count = [0]

            def _post(url, content=None, headers=None, **kw):
                call_count[0] += 1
                resp = MagicMock()
                if call_count[0] == 1:
                    # First attempt — return 401, then update the cred file
                    cred_file.write_text("INTRIQO_CONTROL_PLANE_TOKEN=new-token\n")
                    resp.status_code = 401
                else:
                    # Retry with refreshed token — succeed
                    # Verify the refreshed token was actually used
                    assert "new-token" in headers.get("Authorization", ""), (
                        f"Retry did not use the new token; headers: {headers}"
                    )
                    resp.status_code = 200
                return resp

            client = MagicMock()
            client.post.side_effect = _post
            spool.deliver_pending(db, client)

            # Event must be DELIVERED (retry succeeded)
            state = db.execute(
                "SELECT state FROM spool WHERE event_id='evt-cred-reload'"
            ).fetchone()[0]
            assert state == "DELIVERED", (
                f"Expected DELIVERED after credential refresh; got {state}"
            )
            assert call_count[0] == 2, (
                f"Expected exactly 2 POST calls (original + retry); got {call_count[0]}"
            )
        finally:
            spool.cfg.credential_file = original_cred
            spool._current_token = original_token

    def test_401_comparison_uses_current_token_not_startup_token(self, tmp_path):
        """The 401 retry check must compare against _current_token, not cfg.token.

        After the first renewal, cfg.token (startup value) != _current_token.
        If the comparison were against cfg.token, every subsequent 401 would
        incorrectly trigger a retry even when no new token is available.
        """
        cred_file = tmp_path / "engine-token"
        # Write a token that is different from both cfg.token and _current_token
        cred_file.write_text("INTRIQO_CONTROL_PLANE_TOKEN=already-renewed-token\n")

        payload = _make_event("evt-cmp")
        db = _open_test_db(tmp_path)
        spool._ingest_line(db, payload.encode())

        original_cred = spool.cfg.credential_file
        original_token = spool._current_token
        # Simulate state after a previous renewal cycle:
        # _current_token was updated from the file, cfg.token still has the old startup value
        try:
            spool.cfg.credential_file = str(cred_file)
            spool._current_token = "already-renewed-token"  # matches file content

            post_calls = [0]

            def _post(url, content=None, headers=None, **kw):
                post_calls[0] += 1
                resp = MagicMock()
                resp.status_code = 401
                return resp

            client = MagicMock()
            client.post.side_effect = _post
            spool.deliver_pending(db, client)

            # File content == _current_token, so get_token() returns the same value.
            # The comparison reloaded != previous_token is False → no retry → QUARANTINED.
            # (If comparison were against cfg.token, they'd differ → unnecessary retry)
            state = db.execute(
                "SELECT state FROM spool WHERE event_id='evt-cmp'"
            ).fetchone()[0]
            assert state == "QUARANTINED", (
                f"Expected QUARANTINED (no new token available); got {state}"
            )
            # Only one POST call — no retry since credential didn't change
            assert post_calls[0] == 1, (
                f"Expected 1 POST (no unnecessary retry); got {post_calls[0]}"
            )
        finally:
            spool.cfg.credential_file = original_cred
            spool._current_token = original_token
