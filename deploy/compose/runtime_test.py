"""Destructive fault tests for an isolated, running Compose test project."""
import json
import os
import subprocess
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen


def wait(predicate, seconds=90):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(1)
    raise AssertionError(predicate)


def main():
    project = os.environ["COMPOSE_PROJECT_NAME"]
    if not project.startswith("iqphase") or not os.environ.get("INTRIQO_CONFIG"):
        raise SystemExit("Requires a disposable iqphase* project with its own INTRIQO_CONFIG")
    launcher = Path(os.environ.get("INTRIQO_TEST_LAUNCHER", Path(__file__).resolve().with_name("intriqo")))
    origin = "http://127.0.0.1:" + os.environ["INTRIQO_PORT"]

    def compose(*args, check=True, **env):
        return subprocess.run([launcher, "-p", project, *args], text=True, capture_output=True,
                              timeout=155, check=check, env={**os.environ, **env})

    def execute(service, *args):
        return compose("exec", "-T", service, *args).stdout.strip()

    def sql(statement):
        return execute("postgres", "sh", "-ec",
                       'export PGPASSWORD="$POSTGRES_PASSWORD"; exec psql -U postgres -d intriqo -Atc "$1"',
                       "--", statement)

    def http(path):
        try:
            with urlopen(origin + path, timeout=3) as response:
                return response.status, json.load(response)["status"]
        except HTTPError as exc:
            return exc.code, json.load(exc)["status"]
        except OSError:
            return 0, "unreachable"

    def operational():
        return http("/operational") == (200, "ready")

    def degraded():
        return http("/ready") == (200, "ready") and http("/operational") == (503, "degraded")

    def states():
        return json.loads(execute("spool", "python", "-c",
            "import sqlite3,json; db=sqlite3.connect('/spool/events.sqlite'); "
            "print(json.dumps(dict(db.execute('SELECT event_id,state FROM spool'))))"))

    capacity = int(execute("spool", "printenv", "INTRIQO_SPOOL_MAX_EVENTS"))
    if capacity != 1:
        raise SystemExit("Set INTRIQO_SPOOL_MAX_EVENTS=1 for the fault-test stack")
    wait(operational)
    template = json.loads(execute("sensor", "sh", "-ec",
        "intriqo-engine --synthetic --synthetic-packets 12 --sink file "
        "--output /tmp/example.jsonl >/dev/null && head -1 /tmp/example.jsonl"))
    batch = [dict(template, event_id=str(uuid.uuid4())) for _ in range(4)]
    ids = {item["event_id"] for item in batch}
    quoted = ",".join(f"'{event_id}'" for event_id in sorted(ids))

    def append(events):
        data = "".join(json.dumps(item) + "\n" for item in events)
        execute("sensor", "sh", "-ec", 'printf "%s" "$1" >> /capture/events.jsonl', "--", data)

    def persisted():
        stored = sql(f"SELECT event_id FROM security_events WHERE event_id IN ({quoted})").splitlines()
        return sorted(stored) == sorted(ids)

    compose("stop", "investigation")
    compose("stop", "postgres")
    try:
        append(batch + batch)
        wait(lambda: states().get(batch[0]["event_id"]) == "PENDING")
        def pressure():
            snapshot = json.loads(execute("spool", "cat", "/spool/status.json"))
            return snapshot.get("backpressure") and snapshot["input_backlog_bytes"] > 0
        wait(pressure)
        assert len(ids.intersection(states())) == 1
        print("capacity held one queued ID and retained the rest on disk", flush=True)
        wait(lambda: http("/ready")[0] == 503 and http("/operational")[0] == 503)
        compose("kill", "-s", "SIGKILL", "spool")
    finally:
        compose("start", "postgres")
        compose("start", "spool")
    wait(persisted)
    wait(lambda: all(states()[key] == "DELIVERED" for key in ids))
    print("outage and spool kill recovered", sorted(ids), flush=True)

    # Simulate loss of local receipts after a committed POST.
    compose("stop", "spool")
    compose("run", "--rm", "--no-deps", "-T", "spool", "python", "-c",
            "import sqlite3; db=sqlite3.connect('/spool/events.sqlite'); "
            f'''db.execute("UPDATE spool SET state='DELIVERING' WHERE event_id IN ({quoted})"); db.commit()''')
    compose("start", "spool")
    wait(lambda: all(states()[key] == "DELIVERED" for key in ids))
    assert persisted()
    assert sql(f"SELECT count(*) FROM audit_logs WHERE resource_id IN ({quoted}) "
               "AND action='EVENT_INGESTED'") == str(len(ids))
    print("acknowledgement replay verified", len(ids), flush=True)

    tasks = sql(f"SELECT task_id FROM agent_tasks WHERE event_id IN ({quoted}) "
                "AND task_type='INVESTIGATION'").splitlines()
    assert len(tasks) == len(ids), tasks
    # Use the real service identity, then terminate the claimant with a live lease.
    compose("run", "--rm", "--no-deps", "-T", "investigation", "python", "-c",
            "import os; from intriqo_agents.control_plane.client import ControlPlaneClient; "
            "from intriqo_agents.orchestrator.credential_reload import read_token_from_file; "
            "token=read_token_from_file(os.environ['INTRIQO_CREDENTIAL_FILE']); "
            f"ControlPlaneClient(token=token).claim_task('{tasks[0]}'); os._exit(0)")
    assert sql(f"select status from agent_tasks where task_id='{tasks[0]}'") == "IN_PROGRESS"
    sql(f"UPDATE agent_tasks SET claim_expires_at=now()-interval '1 second' WHERE task_id='{tasks[0]}'")
    compose("start", "investigation")

    def investigation_states():
        rows = sql(
            "SELECT task_id, status, COALESCE((claim_expires_at <= now())::text, 'none') "
            f"FROM agent_tasks WHERE event_id IN ({quoted}) "
            "AND task_type='INVESTIGATION' ORDER BY task_id"
        ).splitlines()
        return [row.split("|") for row in rows]

    def recovered_investigations():
        states = investigation_states()
        if any(status == "FAILED" for _, status, _ in states):
            raise RuntimeError(f"Investigation failed during recovery: {states}")
        return {task_id for task_id, status, _ in states if status == "COMPLETED"} == set(tasks)

    try:
        wait(recovered_investigations)
    except (AssertionError, RuntimeError) as exc:
        tasks_now = investigation_states()
        worker = compose("ps", "-a", "investigation", check=False)
        raise AssertionError(
            f"Investigation recovery for claimant {tasks[0]} failed. "
            f"Task ID, status, lease expired: {tasks_now}. "
            f"Investigation container status: {worker.stdout.strip()}"
        ) from exc
    assert persisted()
    print("reclaimed expired investigation and completed", len(ids), flush=True)
    wait(operational)

    services = ["investigation", "spool"]
    if os.environ.get("INTRIQO_ML_REQUIRED") == "true":
        services.append("ml")
    for service in services:
        compose("stop", service)
        try:
            wait(degraded)
        finally:
            compose("start", service)
        wait(operational)
        print(service, "stale and recovered", flush=True)

    def bad_sensor(setting):
        result = compose("up", "-d", "--no-deps", "--wait", "--wait-timeout", "35", "sensor", check=False,
                         **setting)
        assert result.returncode != 0, result.stdout
        sensor_id = compose("ps", "-aq", "sensor").stdout.strip()
        wait(lambda: int(subprocess.check_output(
            ["docker", "inspect", "-f", "{{.RestartCount}}", sensor_id], text=True
        )) >= 2)
        wait(degraded)
        print("invalid sensor wait exit", result.returncode, flush=True)

    for setting in ({"INTRIQO_CAPTURE_FILTER": "invalid filter ["}, {"INTRIQO_INTERFACE": "iqmissing123"}):
        try:
            bad_sensor(setting)
        finally:
            compose("up", "-d", "--no-deps", "--wait", "sensor")
        wait(operational)
        print("sensor recovered", flush=True)


if __name__ == "__main__":
    main()
