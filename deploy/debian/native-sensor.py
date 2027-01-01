"""Require engine activation and a bound capture socket before notifying systemd."""

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HEARTBEAT = Path("/run/intriqo-native/sensor-health/heartbeat")


def has_capture(pid: int, interface: str) -> bool:
    index = 0 if interface == "any" else socket.if_nametoindex(interface)
    process = Path("/proc") / str(pid)
    if (process / "stat").read_text().rsplit(")", 1)[1].split()[0] in "TtZX":
        return False
    sockets = {str(link.readlink()) for link in (process / "fd").iterdir()}
    for row in (process / "net/packet").read_text().splitlines()[1:]:
        fields = row.split()
        if int(fields[4]) == index and fields[5] == "1" and f"socket:[{fields[8]}]" in sockets:
            return True
    return False


def main() -> int:
    HEARTBEAT.unlink(missing_ok=True)
    interface = os.getenv("INTRIQO_INTERFACE", "lo")
    notify = os.environ.pop("NOTIFY_SOCKET")
    if notify.startswith("@"):
        notify = "\0" + notify[1:]
    with subprocess.Popen(["/usr/lib/intriqo-native/sensor.sh"], stdout=subprocess.PIPE, text=True) as engine:
        def stop(*_):
            engine.terminate()

        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        try:
            for line in engine.stdout:
                print(line, end="", flush=True)
                if "capture_ready=true" in line:
                    break
            else:
                return engine.wait() or 1

            started = False
            while engine.poll() is None:
                if not has_capture(engine.pid, interface):
                    raise RuntimeError(f"No active packet socket for {interface}")
                staging = HEARTBEAT.with_suffix(".tmp")
                staging.write_text(str(int(time.time())))
                staging.chmod(0o640)
                staging.replace(HEARTBEAT)
                if not started:
                    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
                        channel.sendto(b"READY=1", notify)
                    started = True
                try:
                    engine.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    continue
                break
            for line in engine.stdout:
                print(line, end="", flush=True)
            return engine.wait()
        finally:
            HEARTBEAT.unlink(missing_ok=True)
            if engine.poll() is None:
                engine.terminate()
                try:
                    engine.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    engine.kill()


if __name__ == "__main__":
    sys.exit(main())
