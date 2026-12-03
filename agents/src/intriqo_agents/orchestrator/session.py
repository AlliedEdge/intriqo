"""Per-task tool facade. Authority comes from the CP lease, never agent metadata."""

from __future__ import annotations

import copy
import math
import time
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from intriqo_agents.contracts.execution import (
    ExecutionContext,
    ExecutionStatus,
    ExecutionStopped,
    ResultEnvelope,
    identifier,
    timestamp,
)
from intriqo_agents.control_plane.client import ControlPlaneClient, ControlPlaneError
from intriqo_agents.orchestrator.lease import LeaseHeartbeat
from intriqo_agents.state.evidence import EvidenceRecord, GroundingAssessment, canonical_json
from intriqo_agents.state.result import AgentResult

if TYPE_CHECKING:
    from intriqo_agents.investigation.agent import InvestigationAgent


class ScopedSession:
    """Explicit operations only; no passthrough to arbitrary client attributes.

    This capability facade is an application boundary for trusted Python code,
    not a sandbox against hostile plugins inspecting private attributes.
    """

    def __init__(
        self,
        client: ControlPlaneClient,
        token: str,
        context: ExecutionContext,
        *,
        heartbeat_interval: float = 5.0,
        reasoning=None,
    ) -> None:
        if (
            type(heartbeat_interval) not in (int, float)
            or not math.isfinite(heartbeat_interval)
            or heartbeat_interval <= 0
        ):
            raise ValueError("Invalid heartbeat interval")
        self.__client = client
        self.__token = token
        self.context = context
        self.reasoning = reasoning
        self.reasoning_receipt = None
        self.lease_verified = False
        self.reasoning_tool_calls = 0
        self.started = time.monotonic()
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.retries = 0
        self.renewal_failures = 0
        self.stop_status: ExecutionStatus | None = None
        self.failure_category: str | None = None
        self.receipt: dict[str, Any] | None = None
        self.persisted: dict[str, Any] | None = None
        self._allowed_events = set(context.task.event_ids)
        self._expiry = context.task.claim_expires_at
        remaining = (
            (self._expiry - datetime.now(timezone.utc)).total_seconds() if self._expiry else 0
        )
        interval = min(heartbeat_interval, max(0.01, remaining / 3))
        self.heartbeat = LeaseHeartbeat(self, context.task.task_id, token, interval)

    def checkpoint(self) -> None:
        if (
            self.heartbeat.unsafe
            or self._expiry is None
            or self._expiry <= datetime.now(timezone.utc)
        ):
            self.failure_category = "LEASE_LOST"
            raise PermissionError("Lease is no longer safe")
        try:
            self.context.checkpoint()
        except ExecutionStopped as exc:
            self.stop_status = exc.status
            raise

    def _authorize(
        self, operation: str, task_id: str | None = None, *, checkpoint: bool = True
    ) -> None:
        if operation not in self.context.agent.capability.evidence_tools:
            raise PermissionError("Tool not declared by agent capability")
        if task_id is not None and task_id != self.context.task.task_id:
            raise PermissionError("Cross-task operation denied")
        if checkpoint:
            self.checkpoint()

    def _read(self, operation: str, callback: Callable[[], Any]) -> Any:
        for attempt in range(2):
            self._authorize(operation)
            try:
                result = callback()
                self.checkpoint()
                return result
            except ControlPlaneError as exc:
                if attempt or exc.status_code not in {None, 429, 502, 503, 504}:
                    self.failure_category = "CONTROL_PLANE_FAILURE"
                    raise
                self.retries += 1
                # Interruptible, bounded backoff; retry reads only.
                self.context.cancellation.wait(0.05)
        raise AssertionError("Unreachable retry state")

    def reasoning_read_budget(self, seconds: float):
        # Real HTTP clients enforce remaining transport time. Test doubles and
        # trusted in-process tools remain cooperative, checked at return.
        if isinstance(self.__client, ControlPlaneClient):
            return self.__client.read_budget(seconds)
        return nullcontext()

    def get_task(self, task_id: str) -> dict[str, Any]:
        self._authorize("get_task", task_id)
        payload = self._read("get_task", lambda: self.__client.get_task(task_id))
        # Strip arbitrary CP task context before giving it to an implementation.
        payload = copy.deepcopy(payload)
        payload["context"] = {}
        return payload

    def get_event(self, event_id: str) -> dict[str, Any]:
        self._authorize("get_event")
        if event_id not in self._allowed_events:
            raise PermissionError("Cross-task event access denied")
        return self._read("get_event", lambda: self.__client.get_event(event_id))

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        self._authorize("get_incident")
        if incident_id != self.context.task.incident_id:
            raise PermissionError("Cross-task incident access denied")
        incident = self._read("get_incident", lambda: self.__client.get_incident(incident_id))
        if incident.get("incident_id") != incident_id:
            raise ValueError("Incident identity mismatch")
        linked = incident.get("linked_event_ids", [])
        if isinstance(linked, list) and len(linked) <= 128:
            self._allowed_events.update(identifier(eid) for eid in linked)
        return incident

    def get_related_events(self, event_ids: list[str]) -> list[dict[str, Any]]:
        self._authorize("get_related_events")
        if not isinstance(event_ids, list) or len(event_ids) > 128:
            raise ValueError("Invalid related event request")
        return [self.get_event(event_id) for event_id in event_ids]

    def list_findings(self, task_id: str) -> list[dict[str, Any]]:
        self._authorize("list_findings", task_id)
        return self._read("list_findings", lambda: self.__client.list_findings(task_id))

    def renew_task_lease(self, task_id: str, claim_token: str) -> dict[str, Any]:
        self._authorize("renew_task_lease", task_id)
        if claim_token != self.__token:
            raise PermissionError("Invalid lease proof")
        try:
            renewal = self.__client.renew_task_lease(task_id, claim_token)
            if renewal.get("claim_token") != self.__token or renewal.get("status") != "IN_PROGRESS":
                raise PermissionError("Lease renewal rejected")
            expiry = timestamp(renewal["claim_expires_at"])
            if expiry <= datetime.now(timezone.utc):
                raise PermissionError("Expired lease renewal")
            self._expiry = expiry
            self.lease_verified = True
            return renewal
        except Exception:
            self.renewal_failures += 1
            self.failure_category = "LEASE_LOST"
            raise

    def update_task_status(
        self, task_id: str, status: str, claim_token: str | None = None
    ) -> dict[str, Any]:
        self._authorize("update_task_status", task_id)
        if claim_token != self.__token or status not in {"IN_PROGRESS", "FAILED"}:
            raise PermissionError("Invalid lifecycle write")
        if status == "FAILED":
            # The orchestrator persists a typed failure receipt, after the agent
            # unwinds. Do not close the lease before that transaction.
            return {"task_id": task_id, "status": "IN_PROGRESS"}
        return self.__client.update_task_status(task_id, status, claim_token)

    def validate_result(self, result: AgentResult) -> ResultEnvelope:
        envelope = ResultEnvelope.from_result(result, self.context, time.monotonic() - self.started)
        refs = {}
        allowed = {f"ev:v1:cp:event:{eid}" for eid in self._allowed_events}
        allowed.add(f"ev:v1:cp:incident:{self.context.task.incident_id}")
        for item in result.evidence:
            record = EvidenceRecord.from_dict(item)
            if record.evidence_ref not in allowed:
                raise PermissionError("Evidence exceeds task-authorized references")
            if record.evidence_ref in refs and refs[record.evidence_ref] != record.content_hash:
                raise ValueError("Conflicting evidence reference")
            refs[record.evidence_ref] = record.content_hash
        canonical_json(result.metadata)
        if "grounding" in result.metadata:
            grounding = GroundingAssessment.from_dict(result.metadata["grounding"])
            if not set(grounding.evidence_refs) <= set(refs):
                raise ValueError("Ungrounded result reference")
        return envelope

    def _receipt(self, envelope: ResultEnvelope) -> dict[str, Any]:
        return {
            **envelope.to_dict(),
            "started_at": self.started_at,
            "ended_at": datetime.now(timezone.utc).isoformat(),
            "attempt": 1,
            "incident_id": self.context.task.incident_id,
            "retry_count": self.retries,
            "lease_renewal_failures": self.renewal_failures,
        }

    def submit_finding(
        self, finding: Mapping[str, Any], claim_token: str | None = None
    ) -> dict[str, Any]:
        self._authorize("submit_finding", finding.get("task_id"))
        if (
            claim_token != self.__token
            or finding.get("event_id") != self.context.task.event_ids[0]
            or finding.get("incident_id") != self.context.task.incident_id
        ):
            raise PermissionError("Finding assignment mismatch")
        if not isinstance(finding.get("findings"), list) or any(
            not isinstance(value, str) for value in finding["findings"]
        ):
            raise ValueError("Findings must contain strings")
        if type(finding.get("confidence")) not in (int, float):
            raise ValueError("Confidence must be numeric")
        result = AgentResult.from_dict({**finding, "metadata": finding.get("finding_metadata", {})})
        envelope = self.validate_result(result)
        if self.reasoning is not None:
            reasoning = self.reasoning.reason(self.context, result, self)
            self.reasoning_receipt = reasoning.model_dump(mode="json")
            # Optional enrichment must not crowd out deterministic evidence.
            try:
                encoded = canonical_json({**result.metadata, "reasoning": self.reasoning_receipt,
                                          "execution": self._receipt(envelope)})
                if len(encoded.encode("utf-8")) > 60000:
                    raise ValueError("Receipt budget")
            except ValueError:
                self.reasoning_receipt = reasoning.model_copy(update={
                    "status": "UNAVAILABLE", "output": None,
                    "excluded_evidence": {}, "error_category": "PERSISTENCE_BUDGET",
                }).model_dump(mode="json")
            finding = {**finding, "finding_metadata": {**finding.get("finding_metadata", {}),
                                                      "reasoning": self.reasoning_receipt}}
        self.heartbeat.stop_and_join()
        self.checkpoint()
        receipt = self._receipt(envelope)
        body = {
            **finding,
            "error": {"message": "AGENT_FAILED"}
            if result.status == "FAILED"
            else finding.get("error"),
            "finding_metadata": {**finding.get("finding_metadata", {}), "execution": receipt},
        }
        self._submit(body)
        if any(
            self.persisted.get(key) != body.get(key)
            for key in (
                "task_id",
                "agent_name",
                "status",
                "findings",
                "evidence",
                "finding_metadata",
                "confidence",
            )
        ):
            self.failure_category = "ACCEPTED_RESULT_CONFLICT"
            raise ValueError("Accepted finding differs from proposed result")
        self.receipt = receipt
        return self.persisted

    def _submit(self, body: dict[str, Any]) -> None:
        try:
            self.persisted = self.__client.submit_finding(body, self.__token)
        except ControlPlaneError as exc:
            self.failure_category = "SUBMISSION_UNCERTAIN"
            if exc.status_code not in {None, 429, 500, 502, 503, 504}:
                raise
            # Lost acknowledgement: reconcile the accepted result. Never rerun
            # agent work or blindly retry a terminal POST.
            self.retries += 1
            accepted = self.__client.list_findings(self.context.task.task_id)
            if len(accepted) != 1 or any(
                accepted[0].get(k) != body.get(k)
                for k in (
                    "task_id",
                    "agent_name",
                    "status",
                    "evidence",
                    "findings",
                    "finding_metadata",
                    "confidence",
                    "event_id",
                    "incident_id",
                )
            ):
                self.failure_category = "SUBMISSION_UNCERTAIN"
                raise ControlPlaneError("Finding submission outcome is uncertain") from None
            self.persisted = accepted[0]
            self.failure_category: str | None = None

    def persist_failure(self, status: ExecutionStatus, category: str) -> None:
        """Terminal receipt without resuming work after cancellation/deadline."""
        self.heartbeat.stop_and_join()
        if (
            self.persisted is not None
            or self.heartbeat.unsafe
            or self.failure_category in {"LEASE_LOST", "SUBMISSION_UNCERTAIN"}
            or self._expiry <= datetime.now(timezone.utc)
        ):
            return
        envelope = ResultEnvelope(
            self.context.task.task_id,
            self.context.agent,
            status,
            (),
            (),
            (category,),
            (),
            time.monotonic() - self.started,
            self.context.task.trace_id,
        )
        self.receipt = self._receipt(envelope)
        self._submit(
            {
                "task_id": envelope.task_id,
                "agent_name": envelope.agent.agent_id,
                "status": "FAILED",
                "confidence": 0.0,
                "findings": [],
                "evidence": [],
                "event_id": self.context.task.event_ids[0],
                "incident_id": self.context.task.incident_id,
                "error": {"message": category},
                "finding_metadata": {"execution": self.receipt},
            }
        )

    def investigate(self, agent: InvestigationAgent) -> AgentResult:
        return agent.execute_task(
            self.context.task.task_id, self, self.__token, managed_heartbeat=self.heartbeat
        )

    def submit_result(self, result: AgentResult) -> None:
        self.submit_finding(
            {
                "task_id": result.task_id,
                "agent_name": result.agent_name,
                "status": result.status,
                "confidence": result.confidence,
                "findings": list(result.findings),
                "evidence": list(result.evidence),
                "summary": result.summary,
                "error": result.error,
                "finding_metadata": result.metadata,
                "event_id": self.context.task.event_ids[0],
                "incident_id": self.context.task.incident_id,
            },
            self.__token,
        )

    def close(self) -> None:
        self.heartbeat.stop_and_join()

    @property
    def authorized_evidence_refs(self) -> frozenset[str]:
        return frozenset({f"ev:v1:cp:event:{eid}" for eid in self._allowed_events}
                         | {f"ev:v1:cp:incident:{self.context.task.incident_id}"})
