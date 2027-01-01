"""Installed monitoring status, independent of API startup dependencies."""
import json
import os
import time
from pathlib import Path

ROOT = Path(os.environ.get("INTRIQO_RUNTIME_HEALTH_DIR", "/"))
STARTED = time.time()
MAX_AGE = 20


def worker_state(name: str, now: float) -> str:
    path = ROOT / ("spool" if name == "spool" else name + "-health")
    sensor = name == "sensor"
    path /= "heartbeat" if sensor else "status.json"
    try:
        with path.open() as stream:
            age = now - os.fstat(stream.fileno()).st_mtime
            if not 0 <= age < MAX_AGE:
                return "stale"
            if sensor:
                return "ready" if 0 <= now - int(stream.read()) < MAX_AGE else "stale"
            state = json.load(stream)["state"]
            return state if state in ("ready", "degraded", "failed", "starting") else "failed"
    except FileNotFoundError:
        return "starting" if now - STARTED < MAX_AGE else "missing"
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return "failed"


def monitoring(api_ready: bool) -> dict:
    checks = {"api": "ready" if api_ready else "failed"}
    enabled = bool(os.getenv("INTRIQO_RUNTIME_HEALTH"))
    if enabled:
        now = time.time()
        for name in ("sensor", "spool", "investigation"):
            checks[name] = worker_state(name, now)
        if os.getenv("INTRIQO_ML_REQUIRED", "").lower() == "true":
            checks["ml"] = worker_state("ml", now)
    values = set(checks.values())
    if values == {"ready"}:
        state = "ready"
    elif values <= {"ready", "starting"}:
        state = "starting"
    else:
        state = "degraded"
    return {"status": state if enabled else "unmonitored", "components": checks}
