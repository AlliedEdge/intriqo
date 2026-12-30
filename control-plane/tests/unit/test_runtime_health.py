import json
import os
import time

import pytest

from intriqo.api import runtime_health as health


@pytest.fixture
def workers(tmp_path, monkeypatch):
    monkeypatch.setattr(health, "ROOT", tmp_path)
    monkeypatch.setenv("INTRIQO_RUNTIME_HEALTH", "1")
    monkeypatch.delenv("INTRIQO_ML_REQUIRED", raising=False)
    for name in ("spool", "investigation-health", "ml-health", "sensor-health"):
        folder = tmp_path / name
        folder.mkdir()
        if name == "sensor-health":
            (folder / "heartbeat").write_text(str(int(time.time())))
        elif name != "ml-health":
            (folder / "status.json").write_text(json.dumps({"state": "ready"}))
    return tmp_path


@pytest.mark.parametrize("component", ["sensor-health", "investigation-health", "spool", "ml-health"])
def test_heartbeat_expiry_and_recovery(workers, component, monkeypatch):
    assert health.monitoring(True)["status"] == "ready"
    assert "ml" not in health.monitoring(True)["components"]
    monkeypatch.setenv("INTRIQO_ML_REQUIRED", "true")
    (workers / "ml-health/status.json").write_text('{"state":"ready"}')
    path = workers / component / ("heartbeat" if component == "sensor-health" else "status.json")
    os.utime(path, (1, 1))
    assert health.monitoring(True)["status"] == "degraded"
    path.touch()
    assert health.monitoring(True)["status"] == "ready"
    assert health.monitoring(False)["status"] == "degraded"


@pytest.mark.parametrize("content", ['{"state":"failed"}', '{"state":"degraded"}', 'bad', '{}'])
def test_fresh_but_unhealthy_spool(workers, content):
    (workers / "spool/status.json").write_text(content)
    assert health.monitoring(True)["status"] == "degraded"


def test_missing_activation_at_startup_and_after_timeout(workers, monkeypatch):
    (workers / "sensor-health/heartbeat").unlink()
    monkeypatch.setattr(health, "STARTED", time.time())
    assert health.monitoring(True)["status"] == "starting"
    monkeypatch.setattr(health, "STARTED", 0)
    assert health.monitoring(True)["status"] == "degraded"
