"""Orchestrator — coordinates events, tasks, and specialized agent dispatch.

Execution flow
──────────────
SecurityEvent → create_task() → select_agent() → agent.execute() → AgentResult

The full autonomous lifecycle (observe → plan → investigate → correlate →
respond → verify → repeat) will build on this foundation in future phases.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from intriqo_agents.contracts.execution import (
    ExecutionContext,
    ExecutionStatus,
    ExecutionStopped,
    ExecutionTask,
    ResultEnvelope,
)
from intriqo_agents.contracts.security_event import SecurityEvent
from intriqo_agents.control_plane.client import ControlPlaneClient, ControlPlaneError
from intriqo_agents.core.agent import Agent
from intriqo_agents.orchestrator.lifecycle import ExecutionLifecycle, ExecutionMetrics, Lifecycle
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.orchestrator.session import ScopedSession
from intriqo_agents.state.evidence import EvidenceRecord
from intriqo_agents.state.result import AgentResult
from intriqo_agents.state.task import AgentTask

if TYPE_CHECKING:
    from intriqo_agents.reasoning.engine import ReasoningEngine

logger = logging.getLogger("intriqo.agents.orchestrator")


class AgentOrchestrator:
    """Coordinates event routing, task generation, agent dispatch, and result aggregation."""

    _dispatch_lock = threading.Lock()
    _active: set[str] = set()

    def __init__(
        self,
        registry: AgentRegistry,
        client: ControlPlaneClient | None = None,
        *,
        reasoning: ReasoningEngine | None = None,
    ) -> None:
        if not isinstance(registry, AgentRegistry):
            raise TypeError(f"Expected AgentRegistry instance, got {type(registry).__name__}")
        self.registry = registry
        self.client = client
        self.reasoning = reasoning
        self.metrics = ExecutionMetrics()
        self.cancellation = threading.Event()
        # The poller drains a live lease on shutdown. Explicit execution cancellation
        # remains a separate lifecycle outcome.
        self.stop_claims: threading.Event | None = None

    def execute_task(
        self,
        task_id: str,
        claim_token: str | None = None,
        *,
        cancellation: threading.Event | None = None,
        upstream: tuple[ResultEnvelope, ...] = (),
    ) -> AgentResult:
        """Route one existing CP task; a registry identity never grants a lease."""
        if self.client is None or not isinstance(claim_token, str) or not claim_token.strip():
            return AgentResult.failure(
                task_id, "orchestrator", "A client and claim token are required"
            )
        with self._dispatch_lock:
            if task_id in self._active:
                return AgentResult.failure(task_id, "orchestrator", "Duplicate active dispatch")
            self._active.add(task_id)
        started = time.monotonic()
        started_at = datetime.now(timezone.utc).isoformat()
        session = None
        task = None
        implementation = None
        outcome = ExecutionStatus.FAILED
        category: str | None = "INVALID_TASK"
        lifecycle = ExecutionLifecycle()
        agent_duration = 0.0
        initial_retries = 0
        try:
            # GET retries are safe; task work and terminal writes are not retried.
            payload = None
            initial_retries = 0
            for attempt in range(2):
                try:
                    payload = self.client.get_task(task_id)
                    break
                except ControlPlaneError as exc:
                    if attempt or exc.status_code not in {None, 429, 502, 503, 504}:
                        raise
                    initial_retries += 1
                    if cancellation is not None and cancellation.wait(0.05):
                        raise ExecutionStopped(ExecutionStatus.CANCELLED)
            if payload is None:
                raise ValueError("Control Plane returned no task")
            task = ExecutionTask.from_control_plane(payload)
            if task.task_id != task_id:
                raise ValueError("Task identity mismatch")
            category = "AGENT_UNAVAILABLE"
            implementation = self.registry.resolve(task.agent_type, task.task_type)
            context = ExecutionContext(
                task,
                implementation.identity,
                cancellation if cancellation is not None else self.cancellation,
                upstream,
            )
            if task.status in {"COMPLETED", "FAILED"}:
                accepted = self.client.list_findings(task_id)
                if len(accepted) != 1:
                    raise ValueError("Terminal task has no unique accepted result")
                finding = accepted[0]
                result = AgentResult.from_dict(
                    {**finding, "metadata": finding.get("finding_metadata", {})}
                )
                for evidence in result.evidence:
                    EvidenceRecord.from_dict(evidence)
                envelope = ResultEnvelope.from_result(result, context, time.monotonic() - started)
                outcome = ExecutionStatus(
                    result.metadata.get("execution", {}).get("status", envelope.status.value)
                )
                if (
                    outcome in {ExecutionStatus.CANCELLED, ExecutionStatus.TIMED_OUT}
                    and result.status != "FAILED"
                ) or (
                    outcome not in {ExecutionStatus.CANCELLED, ExecutionStatus.TIMED_OUT}
                    and outcome != envelope.status
                ):
                    raise ValueError("Persisted execution outcome mismatch")
                category = (
                    None
                    if outcome in {ExecutionStatus.SUCCESS, ExecutionStatus.PARTIAL_SUCCESS}
                    else outcome.value
                )
                lifecycle.transition(self._terminal(outcome))
                return replace(result, metadata={**result.metadata, "idempotent_replay": True})
            category = "LEASE_REJECTED"
            if (
                task.status != "IN_PROGRESS"
                or task.claim_expires_at is None
                or task.claim_expires_at <= datetime.now(timezone.utc)
            ):
                raise PermissionError("Task has no live lease")
            session = ScopedSession(
                self.client,
                claim_token,
                context,
                heartbeat_interval=implementation.heartbeat_interval(task),
                reasoning=self.reasoning,
            )
            session.retries += initial_retries
            # Existing claim endpoint verifies JWT subject + token before any
            # implementation runs. Never infer ownership from claimed_by alone.
            session.renew_task_lease(task_id, claim_token)
            lifecycle.transition(Lifecycle.CLAIMED)
            session.checkpoint()
            session.heartbeat.start()
            lifecycle.transition(Lifecycle.RUNNING)
            category = "AGENT_EXCEPTION"
            agent_started = time.monotonic()
            try:
                result = implementation.run(context, session)
            finally:
                agent_duration = time.monotonic() - agent_started
            category = "INVALID_RESULT"
            if session.persisted is None:
                session.checkpoint()
            envelope = session.validate_result(result)
            outcome = envelope.status
            if session.persisted is None:
                if result.status != "FAILED":
                    # Extensions may return a result without writing it. Central
                    # submission enforces the same identity/scope contract.
                    session.submit_result(result)
                else:
                    session.persist_failure(outcome, session.failure_category or "AGENT_FAILED")
            lifecycle.transition(self._terminal(outcome))
            category = (
                None
                if outcome in {ExecutionStatus.SUCCESS, ExecutionStatus.PARTIAL_SUCCESS}
                else "AGENT_FAILED"
            )
            return replace(
                result,
                metadata={**result.metadata, "execution": session.receipt,
                          **({"reasoning": session.reasoning_receipt} if session.reasoning_receipt is not None else {})},
                error={"message": category} if result.status == "FAILED" else result.error,
            )
        except Exception as exc:
            outcome = ExecutionStatus.FAILED
            if isinstance(exc, ExecutionStopped):
                outcome = exc.status
                category = outcome.value
            elif session is not None and session.stop_status is not None:
                outcome = session.stop_status
                category = outcome.value
            elif session is not None and session.failure_category:
                category = session.failure_category
            elif isinstance(exc, ControlPlaneError):
                category = "CONTROL_PLANE_FAILURE"
            category = category or "AGENT_FAILED"
            if lifecycle.state in {Lifecycle.PENDING, Lifecycle.CLAIMED, Lifecycle.RUNNING}:
                lifecycle.transition(self._terminal(outcome))
            if session is not None:
                try:
                    session.persist_failure(outcome, category)
                except Exception:
                    # A failed audit/write must not be reported as persisted.
                    session.receipt = None
            identity = implementation.identity.agent_id if implementation else "orchestrator"
            return AgentResult.failure(
                task_id,
                identity,
                category,
                metadata={
                    "execution_status": outcome.value,
                    "trace_id": task.trace_id if task else task_id,
                    "execution": session.receipt if session else None,
                    "lease_unsafe": category in {"LEASE_LOST", "LEASE_REJECTED"},
                },
            )
        finally:
            if session is not None:
                session.close()
            duration = time.monotonic() - started
            retries = session.retries if session else initial_retries
            renewals = session.renewal_failures if session else 0
            self.metrics.record(outcome.value, duration, agent_duration, retries, renewals)
            logger.info(
                "%s",
                json.dumps(
                    {
                        "event": "agent_execution",
                        "task_id": task_id,
                        "trace_id": task.trace_id if task else task_id,
                        "agent_id": implementation.identity.agent_id if implementation else None,
                        "incident_id": task.incident_id if task else None,
                        "attempt": 1,
                        "started_at": started_at,
                        "ended_at": datetime.now(timezone.utc).isoformat(),
                        "status": outcome.value,
                        "failure_category": category,
                        "lifecycle": lifecycle.history,
                        "duration_seconds": duration,
                        "agent_duration_seconds": agent_duration,
                        "retry_count": retries,
                        "lease_renewal_failures": renewals,
                    }
                ),
            )
            with self._dispatch_lock:
                self._active.discard(task_id)

    @staticmethod
    def _terminal(status: ExecutionStatus) -> Lifecycle:
        return {
            ExecutionStatus.SUCCESS: Lifecycle.COMPLETED,
            ExecutionStatus.PARTIAL_SUCCESS: Lifecycle.PARTIALLY_COMPLETED,
            ExecutionStatus.FAILED: Lifecycle.FAILED,
            ExecutionStatus.TIMED_OUT: Lifecycle.TIMED_OUT,
            ExecutionStatus.CANCELLED: Lifecycle.CANCELLED,
        }[status]

    def execute_tasks(
        self, claims: list[tuple[str, str]], *, cancellation: threading.Event | None = None
    ) -> dict[str, AgentResult]:
        """Bounded ordered batch. Dependencies reference earlier accepted results.

        Independent tasks keep running when another fails. No hidden claims,
        task creation, durable workflow store, or agent-to-agent messaging.
        """
        if len(claims) > 128 or len({task_id for task_id, _ in claims}) != len(claims):
            raise ValueError("Batch must contain at most 128 distinct tasks")
        results = {}
        envelopes: dict[str, ResultEnvelope] = {}
        for task_id, token in claims:
            try:
                if self.client is None:
                    raise ValueError("A client is required")
                task = ExecutionTask.from_control_plane(self.client.get_task(task_id))
                upstream = tuple(envelopes[dependency] for dependency in task.prerequisites)
                result = self.execute_task(
                    task_id, token, cancellation=cancellation, upstream=upstream
                )
                results[task_id] = result
                if result.status == "SUCCESS":
                    implementation = self.registry.resolve(task.agent_type, task.task_type)
                    context = ExecutionContext(
                        task, implementation.identity, threading.Event(), upstream
                    )
                    envelopes[task_id] = ResultEnvelope.from_result(result, context, 0.0)
            except Exception:
                results[task_id] = AgentResult.failure(
                    task_id, "orchestrator", "PREREQUISITE_OR_TASK_REJECTED"
                )
        return results

    def create_task(self, event: SecurityEvent, task_id: str | None = None) -> AgentTask:
        """Derive an AgentTask from a SecurityEvent."""
        if not isinstance(event, SecurityEvent):
            raise TypeError(f"Expected SecurityEvent instance, got {type(event).__name__}")

        tid = task_id or f"task-{uuid.uuid4().hex[:8]}"
        priority_map = {"CRITICAL": "URGENT", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
        priority = priority_map.get(event.severity, "MEDIUM")

        return AgentTask(
            task_id=tid,
            task_type="INVESTIGATION",
            description=(
                f"Investigate security incident: {event.event_type} "
                f"from {event.source} targeting {event.target}"
            ),
            security_event=event,
            priority=priority,
            context={"event_metadata": event.metadata},
        )

    def select_agent(self, task: AgentTask) -> Agent | None:
        """Resolve an appropriate agent for the assigned task."""
        if not isinstance(task, AgentTask):
            raise TypeError(f"Expected AgentTask instance, got {type(task).__name__}")
        if task.task_type == "INVESTIGATION":
            return self.registry.find_agent_by_capability("investigation")
        return None

    def process_event(self, event: SecurityEvent) -> AgentResult:
        """Execute end-to-end: SecurityEvent → AgentTask → Agent → AgentResult."""
        if not isinstance(event, SecurityEvent):
            raise TypeError(f"Expected SecurityEvent instance, got {type(event).__name__}")

        logger.info(
            "Orchestrator received event_id='%s' event_type='%s'", event.id, event.event_type
        )
        task = self.create_task(event)
        logger.info("Created task_id='%s' for event_id='%s'", task.task_id, event.id)

        agent = self.select_agent(task)
        if agent is None:
            err_msg = f"No agent available for task_type='{task.task_type}'"
            logger.error("Agent selection failed for task_id='%s': %s", task.task_id, err_msg)
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name="orchestrator",
                error_message=err_msg,
                error_details={"task_type": task.task_type, "event_type": event.event_type},
            )

        logger.info("Dispatching task_id='%s' to agent '%s'", task.task_id, agent.name)
        try:
            result = agent.execute(task)
            logger.info(
                "Task '%s' completed by agent '%s' status='%s'",
                task.task_id,
                agent.name,
                result.status,
            )
            return result
        except Exception as exc:
            logger.exception("Agent '%s' crashed on task '%s'", agent.name, task.task_id)
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name=agent.name,
                error_message=f"Agent execution crashed: {exc}",
                error_details={"exception": str(exc)},
            )
