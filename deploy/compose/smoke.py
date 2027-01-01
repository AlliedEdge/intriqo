#!/usr/bin/env python3
"""Exercise a disposable local Compose installation, including recreation."""

import argparse
import concurrent.futures
import json
import re
import secrets
import subprocess
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="local installed origin")
    parser.add_argument("--project", required=True, help="disposable Compose project")
    parser.add_argument("--launcher", type=Path, default=Path(__file__).with_name("intriqo"))
    args = parser.parse_args()
    origin = args.url.rstrip("/")
    if not re.fullmatch(r"http://127\.0\.0\.1:\d+", origin):
        parser.error("Use a disposable IPv4 loopback origin")
    launcher = str(args.launcher.resolve())

    def compose(*command, **options):
        return subprocess.run([launcher, "-p", args.project, *command], check=True, text=True, **options)

    def request(path, method="GET", body=None, cookie=None, send_origin=True, extra=None):
        headers = dict(extra or {})
        if send_origin:
            headers["Origin"] = origin
        if cookie:
            headers["Cookie"] = cookie
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = Request(origin + path, method=method, headers=headers,
                      data=json.dumps(body).encode() if body is not None else None)
        try:
            with urlopen(req, timeout=10) as response:
                return response.status, response.headers, response.read()
        except HTTPError as error:
            return error.code, error.headers, error.read()

    def wait(predicate):
        for _ in range(30):
            if predicate():
                return
            time.sleep(1)
        raise AssertionError("Expected condition was not reached")

    assert b"Intriqo Console" in request("/")[2]
    assert request("/api/v1/events")[0] == 401
    assert request("/api/v1/installed/readiness")[0] == 401
    assert request("/api/missing")[0] == 404
    assert request("/ready")[2] == b'{"status":"ready"}'
    setup = "/api/v1/installed/setup"
    session = "/api/v1/installed/session"
    if not json.loads(request(setup)[2])["setup_required"]:
        raise SystemExit("Smoke test requires an uninitialized database")
    code = subprocess.check_output([launcher, "setup-code"], text=True).strip()
    username = "validation-admin"
    password = secrets.token_urlsafe(26)
    payload = {"username": username, "password": password, "email": "validation@example.org",
               "setup_code": code}
    assert request(setup, "POST", payload, send_origin=False)[0] == 403
    assert request(setup, "POST", dict(payload, setup_code="wrong"))[0] == 403
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        attempts = [pool.submit(request, setup, "POST", payload) for _ in range(2)]
        assert sorted(attempt.result()[0] for attempt in attempts) == [201, 409]
    assert request(setup, "POST", payload)[0] == 409

    login = {"username": username, "password": password}
    assert request(session, "POST", dict(login, password="wrong"))[0] == 401
    status, headers, result = request(session, "POST", login)
    assert status == 200 and json.loads(result)["role"] == "ADMIN"
    assert "HttpOnly" in headers["Set-Cookie"] and "SameSite=strict" in headers["Set-Cookie"]
    cookie = headers["Set-Cookie"].split(";", 1)[0]
    signed_cookie = cookie.split("=", 1)[1]
    assert request("/api/v1/events", extra={"Authorization": f"Bearer {signed_cookie}"})[0] == 401
    assert request("/api/v1/events", cookie=cookie)[0] == 200
    status, _, body = request("/api/v1/installed/readiness", cookie=cookie)
    assert status == 200
    assert json.loads(body)["monitoring"]["components"] == {
        "api": "ready", "spool": "ready", "sensor": "ready", "investigation": "ready",
    }
    assert request("/operational")[0] == 200
    assert b"Intriqo Console" in request("/system-health")[2]
    assert isinstance(json.loads(request("/health")[2]), dict)
    assert request(session, "DELETE", cookie=cookie, send_origin=False,
                   extra={"Origin": "https://unrelated.example"})[0] == 403

    # This source generates test packets only in process, with no network access.
    compose("exec", "-T", "sensor", "intriqo-engine", "--synthetic",
            "--synthetic-packets", "12", "--sink", "file",
            "--output", "/capture/events.jsonl", stdout=subprocess.DEVNULL)
    def events():
        status, _, body = request("/api/v1/events", cookie=cookie)
        return json.loads(body)["items"] if status == 200 else []
    wait(lambda: len(events()) > 0)
    event_id = events()[0]["event_id"]

    # Ordinary loopback HTTP requests give the live capture engine traffic.
    for _ in range(5):
        assert request("/live")[0] == 200
    compose("stop", "sensor", stdout=subprocess.DEVNULL)
    capture = compose("logs", "--no-color", "sensor", capture_output=True).stdout
    assert re.search(r"shutdown status=(?:complete|interrupted).*packets_received=[1-9]\d*", capture)

    compose("down", stdout=subprocess.DEVNULL)
    compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "120",
            stdout=subprocess.DEVNULL)
    assert request("/api/v1/events/" + event_id, cookie=cookie)[0] == 200
    assert request(setup, "POST", payload)[0] == 409
    assert request(session, "DELETE", cookie=cookie)[0] == 204
    assert request("/api/v1/events", cookie=cookie)[0] == 401
    print("Passed setup race, auth and CSRF, offline sensor event delivery, live capture, service recreation, data and session persistence, and logout.")


if __name__ == "__main__":
    main()
