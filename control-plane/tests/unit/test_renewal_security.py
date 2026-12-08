"""Security tests for credential renewal and credential file handling (Phase 8.4)."""

from __future__ import annotations

import base64
import importlib.util
import json
import logging
import os
import pathlib
import signal as sig_mod
import stat
import sys
import time

import pytest

# ---------------------------------------------------------------------------
# Shared path setup (module level, computed once)
# ---------------------------------------------------------------------------

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]  # intriqo/
_SCRIPTS = _REPO_ROOT / "scripts"
_AGENTS_SRC = _REPO_ROOT / "agents" / "src"

for _p in (str(_SCRIPTS), str(_AGENTS_SRC)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

# intriqo-renew.py is hyphenated — load via importlib
_renew_path = _SCRIPTS / "intriqo-renew.py"
if "intriqo_renew" not in sys.modules:
    _spec = importlib.util.spec_from_file_location("intriqo_renew", _renew_path)
    _mod = importlib.util.module_from_spec(_spec)
    sys.modules["intriqo_renew"] = _mod
    _spec.loader.exec_module(_mod)

from intriqo_renew import _build_static_registry, _write_credential, ServiceEntry  # noqa: E402
from intriqo_agents.orchestrator.credential_reload import read_token_from_file   # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_jwt(subject: str, role: str, exp_offset: int = 900) -> str:
    now = int(time.time())
    payload = {"sub": subject, "role": role, "exp": now + exp_offset, "iat": now}
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=")
    return f"{header.decode()}.{body.decode()}.fakesignature"


def _write_cred(tmp_path: pathlib.Path, key: str, token: str, mode: int = 0o640) -> pathlib.Path:
    p = tmp_path / "cred.env"
    p.write_text(f"{key}={token}\n")
    p.chmod(mode)
    return p


# ---------------------------------------------------------------------------
# Credential file reading
# ---------------------------------------------------------------------------

class TestCredentialFileReading:
    def test_reads_valid_key_value_file(self, tmp_path):
        token = _make_jwt("inv-worker", "AGENT")
        p = _write_cred(tmp_path, "INTRIQO_AGENT_TOKEN", token)
        assert read_token_from_file(str(p), "INTRIQO_AGENT_TOKEN") == token

    def test_rejects_symlink(self, tmp_path):
        real = tmp_path / "real.env"
        real.write_text("INTRIQO_AGENT_TOKEN=abc\n")
        link = tmp_path / "link.env"
        link.symlink_to(real)
        assert read_token_from_file(str(link), "INTRIQO_AGENT_TOKEN") is None

    def test_missing_key_returns_none(self, tmp_path):
        p = tmp_path / "cred.env"
        p.write_text("SOME_OTHER_KEY=value\n")
        assert read_token_from_file(str(p), "INTRIQO_AGENT_TOKEN") is None

    def test_missing_file_returns_none(self, tmp_path):
        assert read_token_from_file(str(tmp_path / "nonexistent.env"), "INTRIQO_AGENT_TOKEN") is None

    def test_empty_value_returns_none(self, tmp_path):
        p = tmp_path / "cred.env"
        p.write_text("INTRIQO_AGENT_TOKEN=\n")
        assert read_token_from_file(str(p), "INTRIQO_AGENT_TOKEN") is None

    def test_malformed_file_returns_none(self, tmp_path):
        p = tmp_path / "cred.env"
        p.write_bytes(b"\x00\xff\xfe malformed")
        assert read_token_from_file(str(p), "INTRIQO_AGENT_TOKEN") is None


# ---------------------------------------------------------------------------
# Atomic credential file write
# ---------------------------------------------------------------------------

class TestAtomicCredentialWrite:
    def _entry(self, tmp_path: pathlib.Path) -> ServiceEntry:
        return ServiceEntry(
            subject="inv-worker",
            env_key="INTRIQO_AGENT_TOKEN",
            credential_file=str(tmp_path / "inv-token"),
            systemd_unit="intriqo-worker@inv.service",
            reload_signal=sig_mod.SIGHUP,
        )

    def test_writes_key_value_format(self, tmp_path):
        logger = logging.getLogger("test")
        token = _make_jwt("inv-worker", "AGENT")
        entry = self._entry(tmp_path)
        assert _write_credential(entry, token, logger)
        content = (tmp_path / "inv-token").read_text()
        assert content.strip() == f"INTRIQO_AGENT_TOKEN={token}"

    def test_rejects_symlink_destination(self, tmp_path):
        logger = logging.getLogger("test")
        real = tmp_path / "real.env"
        real.write_text("original\n")
        link = tmp_path / "inv-token"
        link.symlink_to(real)
        entry = ServiceEntry(
            subject="inv-worker", env_key="INTRIQO_AGENT_TOKEN",
            credential_file=str(link), systemd_unit="intriqo-worker@inv.service",
            reload_signal=sig_mod.SIGHUP,
        )
        assert not _write_credential(entry, _make_jwt("inv-worker", "AGENT"), logger)
        assert (tmp_path / "real.env").read_text() == "original\n"

    def test_file_permission_is_640(self, tmp_path):
        logger = logging.getLogger("test")
        entry = self._entry(tmp_path)
        _write_credential(entry, _make_jwt("inv-worker", "AGENT"), logger)
        mode = stat.S_IMODE((tmp_path / "inv-token").stat().st_mode)
        assert mode == 0o640


# ---------------------------------------------------------------------------
# Expiry detection
# ---------------------------------------------------------------------------

class TestExpiryDetection:
    def test_valid_token_reports_positive_remaining(self, tmp_path):
        from intriqo.api.readiness import _credential_file_remaining
        token = _make_jwt("engine-ingester", "AGENT", exp_offset=900)
        p = _write_cred(tmp_path, "INTRIQO_CONTROL_PLANE_TOKEN", token)
        remaining = _credential_file_remaining(str(p))
        assert remaining is not None and remaining > 800

    def test_expired_token_reports_negative(self, tmp_path):
        from intriqo.api.readiness import _credential_file_remaining
        token = _make_jwt("engine-ingester", "AGENT", exp_offset=-60)
        p = _write_cred(tmp_path, "INTRIQO_CONTROL_PLANE_TOKEN", token)
        remaining = _credential_file_remaining(str(p))
        assert remaining is not None and remaining < 0

    def test_missing_file_returns_none(self, tmp_path):
        from intriqo.api.readiness import _credential_file_remaining
        assert _credential_file_remaining(str(tmp_path / "nonexistent")) is None

    def test_symlink_returns_none(self, tmp_path):
        from intriqo.api.readiness import _credential_file_remaining
        real = tmp_path / "real.env"
        real.write_text(f"INTRIQO_CONTROL_PLANE_TOKEN={_make_jwt('x', 'AGENT')}\n")
        link = tmp_path / "link.env"
        link.symlink_to(real)
        assert _credential_file_remaining(str(link)) is None

    def test_engine_credential_and_renewal_status_isolation(self, tmp_path):
        """Phase 8.6A: API reads ONLY the engine credential directly;
        worker expiry comes from the renewal status file, not worker JWTs."""
        import json as _json

        # Engine credential file — API may read this
        engine_env = tmp_path / "engine.env"
        engine_env.write_text(
            f"INTRIQO_CONTROL_PLANE_TOKEN={_make_jwt('e', 'AGENT', 900)}\n"
        )
        os.environ["INTRIQO_ENGINE_CREDENTIAL_FILE"] = str(engine_env)

        # Renewal status file — worker expiry metadata (sanitized, no tokens)
        status_file = tmp_path / "renew-status.json"
        status_file.write_text(_json.dumps({
            "supervisor_pid": 12345,
            "last_cycle_at": time.time(),
            "subjects": ["inv-worker", "ti-worker", "cor-worker", "response-worker"],
            "last_renewed": {},
            "failed_subjects": [],
            "cycle_failures": 0,
            "credential_expiry": {
                "inv-worker": 500.0, "ti-worker": 100.0,
                "cor-worker": 450.0, "response-worker": 300.0,
            },
            "min_expiry_seconds": 100.0,
        }))
        os.environ["INTRIQO_RENEW_STATUS_FILE"] = str(status_file)

        try:
            # Engine credential remaining (direct file read)
            from intriqo.api.readiness import (
                _engine_credential_remaining, _read_renew_status,
            )
            engine_rem = _engine_credential_remaining()
            assert engine_rem is not None and engine_rem > 800

            # Worker expiry from renewal status (no worker JWT file read)
            status = _read_renew_status()
            assert status.get("min_expiry_seconds") == 100.0
            assert status["credential_expiry"]["ti-worker"] == 100.0

            # Verify the API has no function that reads worker credential files
            import intriqo.api.readiness as r
            assert not hasattr(r, "_minimum_credential_remaining")
        finally:
            os.environ.pop("INTRIQO_ENGINE_CREDENTIAL_FILE", None)
            os.environ.pop("INTRIQO_RENEW_STATUS_FILE", None)


# ---------------------------------------------------------------------------
# Token redaction (source inspection)
# ---------------------------------------------------------------------------

class TestTokenRedaction:
    def test_spool_does_not_log_response_bodies(self):
        spool_src = (_SCRIPTS / "intriqo-spool.py").read_text()
        assert "resp.text" not in spool_src

    def test_renewal_does_not_log_token_strings(self):
        renew_src = (_SCRIPTS / "intriqo-renew.py").read_text()
        # The supervisor writes tokens to files; it must not pass them to logger.*()
        import re
        logger_calls = re.findall(r'logger\.\w+\(.*\)', renew_src)
        for call in logger_calls:
            assert "token" not in call.lower() or "type(exc)" in call or "subject" in call, \
                f"potential token value in logger call: {call}"


# ---------------------------------------------------------------------------
# Static registry
# ---------------------------------------------------------------------------

class TestStaticRegistry:
    def test_has_exactly_five_entries(self):
        assert len(_build_static_registry()) == 5

    def test_expected_subjects(self):
        subjects = {e.subject for e in _build_static_registry()}
        assert subjects == {"engine-ingester", "inv-worker", "ti-worker", "cor-worker", "response-worker"}

    def test_distinct_credential_files(self):
        files = [e.credential_file for e in _build_static_registry()]
        assert len(files) == len(set(files))

    def test_engine_uses_sigusr1(self):
        entry = next(e for e in _build_static_registry() if e.subject == "engine-ingester")
        assert entry.reload_signal == sig_mod.SIGUSR1

    def test_workers_use_sighup(self):
        workers = [e for e in _build_static_registry() if e.subject != "engine-ingester"]
        assert all(e.reload_signal == sig_mod.SIGHUP for e in workers)

    def test_entries_have_systemd_units(self):
        """Every registry entry must have a non-empty systemd_unit string."""
        for entry in _build_static_registry():
            assert entry.systemd_unit, f"empty systemd_unit for {entry.subject}"
        # Verify unit names are well-formed
        engine = next(e for e in _build_static_registry() if e.subject == "engine-ingester")
        assert engine.systemd_unit == "intriqo-engine.service"
        workers = [e for e in _build_static_registry() if e.subject != "engine-ingester"]
        assert all("intriqo-worker@" in e.systemd_unit for e in workers)
