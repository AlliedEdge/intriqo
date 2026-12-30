"""Start the existing workers and notify the investigation poller on credential rotation."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> int:
    worker = sys.argv[1]
    if os.environ.get("INTRIQO_POLL_STATUS") or os.environ.get("INTRIQO_TRANSPORT_PROBE"):
        status = os.environ.get("INTRIQO_POLL_STATUS") or os.environ["INTRIQO_SPOOL_STATUS_FILE"]
        Path(status).unlink(missing_ok=True)
        Path("/tmp/started").touch()
    credential = Path(os.environ["INTRIQO_CREDENTIAL_FILE"])
    if not credential.is_file():
        raise SystemExit("Worker credential is unavailable")
    if worker == "spool":
        os.umask(0o007)
        script = Path(__file__).with_name("intriqo-spool.py")
        os.execv(sys.executable, [sys.executable, str(script)])

    if worker != "investigation":
        raise SystemExit("Unknown worker")
    version = credential.stat().st_ino
    process = subprocess.Popen([
        sys.executable, "-m", "intriqo_agents.orchestrator.main", "--poll", "--poll-interval", "2",
    ])

    def stop(signum, _frame):
        if process.poll() is None:
            process.send_signal(signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    while process.poll() is None:
        time.sleep(1)
        try:
            current = credential.stat().st_ino
        except FileNotFoundError:
            continue
        if current != version and process.poll() is None:
            process.send_signal(signal.SIGHUP)
            version = current
    return process.returncode


if __name__ == "__main__":
    sys.exit(main())
