"""Upgrade installer configuration without replacing site settings or secrets."""

import os
import tempfile
from pathlib import Path

base = Path("/etc/intriqo-native")
runtime = "/run/intriqo-native"
spool = runtime + "/spool/status.json"
for name in ("app", "database", "sensor", "worker"):
    path = base / (name + ".env")
    if not path.is_file() or path.is_symlink():
        raise SystemExit(f"Restore {path} before continuing")
    os.chown(path, 0, 0)
    path.chmod(0o600)

files = {
    "native": {
        "INTRIQO_RUNTIME_HEALTH": "1",
        "INTRIQO_INSTALL_PROFILE": "native",
        "INTRIQO_RUNTIME_HEALTH_DIR": runtime,
        "INTRIQO_INSTALL_CREDENTIALS": runtime + "/credentials",
        "INTRIQO_INSTALL_GROUP_CREDENTIALS": "true",
        "INTRIQO_SPOOL_STATUS_FILE": spool,
    },
    "spool": {
        "INTRIQO_SPOOL_INPUT_FILE": "/var/lib/intriqo-native/capture/events.jsonl",
        "INTRIQO_SPOOL_DB": "/var/lib/intriqo-native/spool/events.sqlite",
        "INTRIQO_SPOOL_STATUS_FILE": spool,
        "INTRIQO_TRANSPORT_PROBE": "1",
        "INTRIQO_SPOOL_INPUT_ROTATE_BYTES": "16777216",
    },
    "investigation": {
        "INTRIQO_POLL_STATUS": runtime + "/investigation-health/status.json",
    },
}


def write(name, content):
    path = base / (name + ".env")
    with tempfile.NamedTemporaryFile(mode="w", dir=base, delete=False) as temp:
        temp.write(content)
        temp.flush()
        os.fsync(temp.fileno())
    os.replace(temp.name, path)


# Move RC6 spool-specific settings out of the shared, non-secret URL file.
common, overrides = [], {}
for line in (base / "worker.env").read_text().splitlines():
    key, _, value = line.partition("=")
    if key.startswith("INTRIQO_SPOOL_"):
        overrides[key] = value
    else:
        common.append(line)
for name, settings in files.items():
    if name == "spool":
        settings.update(overrides)
        settings["INTRIQO_SPOOL_STATUS_FILE"] = spool
    if not (base / (name + ".env")).exists():
        write(name, "".join(f"{key}={value}\n" for key, value in settings.items()))
if overrides:
    write("worker", "\n".join(common) + "\n")
app = (base / "app.env").read_text().splitlines()
obsolete = {"INTRIQO_INSTALL_CREDENTIALS", "INTRIQO_INSTALL_GROUP_CREDENTIALS", "INTRIQO_SPOOL_STATUS_FILE"}
if any(line.partition("=")[0] in obsolete for line in app):
    write("app", "".join(line + "\n" for line in app if line.partition("=")[0] not in obsolete))
