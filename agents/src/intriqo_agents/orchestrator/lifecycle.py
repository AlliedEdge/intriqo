"""Execution lifecycle and thread-safe, bounded in-process measurements."""

from __future__ import annotations

import threading
from collections import Counter
from enum import Enum


class Lifecycle(str, Enum):
    PENDING = "PENDING"
    CLAIMED = "CLAIMED"
    RUNNING = "RUNNING"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


CP_STATUS = {
    Lifecycle.PENDING: "PENDING",
    Lifecycle.CLAIMED: "IN_PROGRESS",
    Lifecycle.RUNNING: "IN_PROGRESS",
    Lifecycle.PARTIALLY_COMPLETED: "COMPLETED",
    Lifecycle.COMPLETED: "COMPLETED",
    Lifecycle.FAILED: "FAILED",
    Lifecycle.TIMED_OUT: "FAILED",
    Lifecycle.CANCELLED: "FAILED",
}
TERMINAL = frozenset(set(Lifecycle) - {Lifecycle.PENDING, Lifecycle.CLAIMED, Lifecycle.RUNNING})


class ExecutionLifecycle:
    def __init__(self) -> None:
        self.state = Lifecycle.PENDING
        self.history = [self.state.value]

    def transition(self, target: Lifecycle) -> None:
        allowed = {
            Lifecycle.PENDING: {Lifecycle.CLAIMED, *TERMINAL},
            Lifecycle.CLAIMED: {Lifecycle.RUNNING, *TERMINAL},
            Lifecycle.RUNNING: TERMINAL,
        }
        if target not in allowed.get(self.state, set()):
            raise ValueError("Invalid execution lifecycle transition")
        self.state = target
        self.history.append(target.value)


class ExecutionMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: Counter[str] = Counter()
        self._duration = 0.0
        self._agent_duration = 0.0

    def record(
        self,
        status: str,
        duration: float,
        agent_duration: float,
        retries: int,
        renewal_failures: int,
    ) -> None:
        with self._lock:
            self._counts[status] += 1
            self._counts["executions"] += 1
            self._counts["retries"] += retries
            self._counts["lease_renewal_failures"] += renewal_failures
            self._duration += duration
            self._agent_duration += agent_duration

    def snapshot(self) -> dict[str, int | float]:
        with self._lock:
            total = self._counts["executions"]
            return {
                **self._counts,
                "task_duration_seconds": self._duration,
                "agent_duration_seconds": self._agent_duration,
                "failure_rate": self._counts["FAILED"] / total if total else 0.0,
                "timeout_rate": self._counts["TIMED_OUT"] / total if total else 0.0,
                **{
                    f"{name.lower()}_rate": self._counts[name] / total if total else 0.0
                    for name in ("SUCCESS", "PARTIAL_SUCCESS", "FAILED", "TIMED_OUT", "CANCELLED")
                },
            }
