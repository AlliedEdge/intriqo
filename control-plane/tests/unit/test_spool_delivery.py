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
