"""Shared existing lease heartbeat; one renewal worker per execution."""

from __future__ import annotations

import logging
import threading
from collections.abc import Mapping
from typing import TYPE_CHECKING

from intriqo_agents.control_plane.client import ControlPlaneClient

if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession

logger = logging.getLogger("intriqo.agents.lease")


class LeaseHeartbeat:
    """Bounded lease-renewal worker for one remote task execution."""

    def __init__(
        self,
        client: ControlPlaneClient | ScopedSession,
        task_id: str,
        claim_token: str,
        interval_seconds: float,
    ) -> None:
        self._client = client
        self._task_id = task_id
        self._claim_token = claim_token
        self._interval_seconds = max(interval_seconds, 0.01)
        self._stop = threading.Event()
        self._unsafe = threading.Event()
        self._thread = threading.Thread(
            target=self._run,
            name=f"intriqo-lease-{task_id}",
            daemon=True,
        )

    @property
    def unsafe(self) -> bool:
        return self._unsafe.is_set()

    def start(self) -> None:
        self._thread.start()

    def stop_and_join(self) -> None:
        self._stop.set()
        if self._thread.ident is not None:
            self._thread.join()

    def _run(self) -> None:
        while not self._stop.wait(self._interval_seconds):
            try:
                renew = getattr(self._client, "renew_task_lease", None)
                if not callable(renew):
                    renew = getattr(self._client, "renew_task", None)
                if not callable(renew):
                    raise TypeError("Control Plane client has no lease renewal method")
                renewal = renew(self._task_id, self._claim_token)
                if not isinstance(renewal, Mapping):
                    raise TypeError("Control Plane returned a malformed lease renewal")
                returned_token = renewal.get("claim_token")
                if returned_token != self._claim_token:
                    raise RuntimeError("Control Plane did not return the current lease token")
                if renewal.get("status") != "IN_PROGRESS":
                    raise RuntimeError("Control Plane did not keep the task in progress")
            except Exception as exc:  # noqa: BLE001 - ownership loss is fail-closed
                self._unsafe.set()
                # Never include request headers or token-bearing exception data
                # in logs.  The task ID is safe operational context.
                logger.error(
                    "Lease renewal failed for task_id='%s' (%s)",
                    self._task_id,
                    type(exc).__name__,
                )
                return
