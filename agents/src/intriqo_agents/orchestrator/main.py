"""Standalone demo entrypoint for the Intriqo autonomous agent platform."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from intriqo_agents.contracts.security_event import SecurityEvent
from intriqo_agents.control_plane.client import (
    ControlPlaneClient,
    ControlPlaneError,
    ControlPlaneNotFound,
)
from intriqo_agents.correlation.runtime import configured_correlation
from intriqo_agents.investigation.agent import InvestigationAgent
from intriqo_agents.orchestrator.orchestrator import AgentOrchestrator
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.reasoning.runtime import configured_reasoning
from intriqo_agents.response.agent import ResponseAgent
from intriqo_agents.threat_intel.runtime import configured_agent

RECOVERABLE_TASK_STATUSES = frozenset({"PENDING", "IN_PROGRESS"})


class ClientFactory(Protocol):
    def __call__(self, *, token: str | None = None) -> ControlPlaneClient: ...


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def run_demo() -> int:
    setup_logging()
    print("\n========================================================")
    print("  INTRIQO AUTONOMOUS AGENT PLATFORM — DEMO")
    print("========================================================\n")

    # Sample event (mirrors the fixture used in tests)
    event = SecurityEvent(
        id="evt-demo-001",
        timestamp=datetime(2026, 9, 12, 10, 0, 0, tzinfo=timezone.utc),
        event_type="PORT_SCAN_DETECTED",
        severity="HIGH",
        source="10.0.0.10",
        target="10.0.0.20",
        metadata={"distinct_ports": 10, "detector": "PortScanDetector", "window_seconds": 300},
    )

    registry = AgentRegistry()
    registry.register(InvestigationAgent())
    orchestrator = AgentOrchestrator(registry)

    print(f"[*] Processing SecurityEvent: {event.id} ({event.event_type})")
    print(f"    Source: {event.source} → Target: {event.target}")
    print(f"    Severity: {event.severity}\n")

    result = orchestrator.process_event(event)

    print("\n--------------------------------------------------------")
    print("  AGENT RESULT")
    print("--------------------------------------------------------")
    print(json.dumps(result.to_dict(), indent=2))
    print("--------------------------------------------------------\n")

    if result.status == "SUCCESS":
        print("[+] Investigation completed successfully.")
        return 0
    print(f"[-] Investigation status: {result.status}")
    return 1


def run_task(task_id: str) -> int:
    """Execute one persisted task; credentials are read from the environment."""
    setup_logging()
    logger = logging.getLogger("intriqo.agents.runner")
    with ControlPlaneClient() as client:
        claim = _claim_task(client, task_id, logger)
        if claim is None:
            return 1
        registry = AgentRegistry([InvestigationAgent(), configured_agent(), configured_correlation(), ResponseAgent()])
        orchestrator = AgentOrchestrator(registry, client)
        reasoning = configured_reasoning(registry)
        orchestrator.reasoning = reasoning
        try:
            result = orchestrator.execute_task(task_id, claim["claim_token"])
        finally:
            if reasoning is not None:
                reasoning.close()
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.status in {"SUCCESS", "INCONCLUSIVE"} else 1


def _claim_task(
    client: ControlPlaneClient,
    task_id: str,
    logger: logging.Logger,
    *,
    polling: bool = False,
) -> dict[str, Any] | None:
    """Claim a task and return its lease proof without logging the token."""
    try:
        claim = client.claim_task(task_id)
    except ControlPlaneNotFound as exc:
        logger.info("Skipping task_id='%s': task was not found while claiming: %s", task_id, exc)
        return None
    except ControlPlaneError as exc:
        if exc.status_code == 409:
            logger.info("Skipping task_id='%s': claim conflict: %s", task_id, exc)
        else:
            if polling:
                raise
            logger.error("Could not claim task_id='%s': %s", task_id, exc)
        return None
    except Exception as exc:  # noqa: BLE001 - a failed claim must never execute unclaimed work
        if polling:
            raise
        logger.error("Could not claim task_id='%s': %s", task_id, exc)
        return None

    claim_token = claim.get("claim_token")
    if not isinstance(claim_token, str) or not claim_token.strip():
        if polling:
            raise ValueError("Missing claim token")
        logger.error("Could not claim task_id='%s': response did not include a claim token", task_id)
        return None
    return claim


def _poll_status(state: str) -> None:
    destination = os.environ.get("INTRIQO_POLL_STATUS")
    if destination:
        path = Path(destination)
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps({"state": state}))
        temporary.replace(path)


def poll_once(client: ControlPlaneClient, orchestrator: AgentOrchestrator) -> int:
    """Process each recoverable persisted investigation task once."""
    logger = logging.getLogger("intriqo.agents.poller")
    processed = 0
    poll_ok = True
    tasks = client.list_tasks(task_type="INVESTIGATION")
    supported = {"INVESTIGATION"}
    registry = getattr(orchestrator, "registry", None)
    if registry is not None and any(i.agent_type.value == "THREAT_INTEL" for i in registry.identities()):
        supported.add("THREAT_INTEL")
        tasks += client.list_tasks(task_type="THREAT_INTEL")
    if registry is not None and any(i.agent_type.value == "CORRELATION" for i in registry.identities()):
        supported.add("CORRELATION")
        tasks += client.list_tasks(task_type="CORRELATION")
    if registry is not None and any(i.agent_type.value == "RESPONSE" for i in registry.identities()):
        supported.add("RESPONSE")
        tasks += client.list_tasks(task_type="RESPONSE")
    for task in tasks:
        stop_claims = getattr(orchestrator, "stop_claims", None)
        if stop_claims is not None and stop_claims.is_set():
            break
        if (
            task.get("task_type") not in supported
            or task.get("status") not in RECOVERABLE_TASK_STATUSES
        ):
            continue
        task_id = task.get("task_id")
        if not task_id:
            logger.warning(
                "Skipping persisted investigation task without task_id"
            )
            continue
        try:
            claim = _claim_task(client, task_id, logger, polling=True)
        except Exception as exc:  # noqa: BLE001 - keep processing independent tasks
            poll_ok = False
            logger.error("Could not claim task_id='%s': %s", task_id, exc)
            continue
        if claim is None:
            continue
        try:
            result = orchestrator.execute_task(task_id, claim["claim_token"])
        except Exception as exc:  # noqa: BLE001 - one malformed task must not starve the queue
            poll_ok = False
            logger.error("Task execution failed for task_id='%s': %s", task_id, exc)
            continue
        if result.status == "FAILED":
            poll_ok = False
        _poll_status("ready" if poll_ok else "failed")
        processed += 1
        logger.info("Processed task_id='%s' status='%s'", task_id, result.status)
    _poll_status("ready" if poll_ok else "failed")
    return processed


def run_polling(
    poll_interval: float = 5.0,
    *,
    client_factory: ClientFactory | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """Continuously process recoverable Control Plane tasks until signalled.

    Credential reload (Phase 8.4):
    When the renewal supervisor writes a new token and sends SIGHUP, the
    polling loop notices the reload flag after the current poll_once() completes.
    It reads the new token from INTRIQO_CREDENTIAL_FILE (KEY=VALUE format), then
    closes and rebuilds the ControlPlaneClient with the updated credential.

    If the credential file is missing or unreadable after SIGHUP, the worker
    exits cleanly (return 1) so systemd can restart it.  Task ownership is
    preserved: the new token takes effect only between poll cycles, never during
    an active task claim.

    A renewed JWT does NOT substitute for the existing claim token (lease proof).
    The API validates them independently.
    """
    if poll_interval < 0:
        raise ValueError("poll_interval must be non-negative")

    setup_logging()
    stop = stop_event if stop_event is not None else threading.Event()
    logger = logging.getLogger("intriqo.agents.poller")
    previous_handlers: dict[int, Any] = {}
    orchestrator = None

    # Credential reload support (Phase 8.4)
    from intriqo_agents.orchestrator.credential_reload import (
        apply_credential_reload,
        clear_reload,
        get_credential_file,
        install_reload_handler,
        reload_requested,
    )
    previous_handlers[signal.SIGHUP] = install_reload_handler()
    credential_file = get_credential_file()

    def request_stop(signum: int, _frame: Any) -> None:
        logger.info("Received %s; stopping agent poller", signal.Signals(signum).name)
        stop.set()

    exit_code = 0
    try:
        for registered_signal in (signal.SIGINT, signal.SIGTERM):
            previous_handlers[registered_signal] = signal.signal(registered_signal, request_stop)

        factory = client_factory or ControlPlaneClient
        current_token: str | None = None
        client: ControlPlaneClient | None = None

        def build_client() -> ControlPlaneClient:
            """Build a client using the credential file when configured."""
            if credential_file:
                from intriqo_agents.orchestrator.credential_reload import read_token_from_file
                token = read_token_from_file(credential_file, "INTRIQO_AGENT_TOKEN")
                if token:
                    nonlocal current_token
                    current_token = token
                    return factory(token=token)
            return factory()

        client = build_client()
        registry = AgentRegistry([InvestigationAgent(), configured_agent(),
                                  configured_correlation(), ResponseAgent()])
        orchestrator = AgentOrchestrator(registry, client)
        try:
            orchestrator.stop_claims = stop
            orchestrator.reasoning = configured_reasoning(registry)
            while not stop.is_set():
                try:
                    poll_once(client, orchestrator)
                except Exception as exc:  # noqa: BLE001 - keep polling after transient failures
                    _poll_status("failed")
                    logger.error("Agent poll failed: %s", exc)

                # Credential reload (Phase 8.4): applied only between poll
                # cycles, never during an active task claim.  Both the client
                # and the orchestrator are rebuilt so the new credential is
                # actually used for subsequent API calls.
                if reload_requested() and not stop.is_set():
                    new_token = apply_credential_reload(credential_file, "INTRIQO_AGENT_TOKEN")
                    if new_token is None:
                        logger.error("credential reload failed; exiting for supervised restart")
                        stop.set()
                        exit_code = 1
                    elif new_token != current_token:
                        logger.info("rebuilding client and orchestrator with renewed credential")
                        old_client = client
                        try:
                            client = factory(token=new_token)
                            orchestrator = AgentOrchestrator(registry, client)
                            orchestrator.stop_claims = stop
                            orchestrator.reasoning = configured_reasoning(registry)
                        except Exception as exc:  # noqa: BLE001
                            logger.error("client rebuild failed: %s", exc)
                            stop.set()
                            exit_code = 1
                        else:
                            current_token = new_token
                        try:
                            old_client.close()
                        except Exception:
                            pass
                    clear_reload()

                stop.wait(poll_interval)
        finally:
            try:
                if orchestrator is not None and orchestrator.reasoning is not None:
                    orchestrator.reasoning.close()
            except Exception:
                pass
            try:
                if client is not None:
                    client.close()
            except Exception:
                pass
    finally:
        for signal_number, previous in previous_handlers.items():
            signal.signal(signal_number, previous)
    return exit_code


def _non_negative_float(value: str) -> float:
    interval = float(value)
    if interval < 0:
        raise argparse.ArgumentTypeError("poll interval must be non-negative")
    return interval


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the Intriqo deterministic investigation agent")
    parser.add_argument("--task-id", help="Persisted Control Plane AgentTask to execute")
    parser.add_argument(
        "--poll", "--poll-tasks", dest="poll", action="store_true",
        help="Poll the Control Plane for persisted investigation tasks",
    )
    parser.add_argument(
        "--poll-interval", type=_non_negative_float, default=5.0,
        help="Seconds between Control Plane polls (default: 5)",
    )
    args = parser.parse_args(argv)
    if args.poll and args.task_id:
        parser.error("--poll cannot be combined with --task-id")
    if args.poll:
        return run_polling(args.poll_interval)
    return run_task(args.task_id) if args.task_id else run_demo()


if __name__ == "__main__":
    sys.exit(main())
