"""Per-task tool facade. Authority comes from the CP lease, never agent metadata."""

from __future__ import annotations

import copy
import math
import time
from collections.abc import Callable, Mapping
from contextlib import AbstractContextManager, nullcontext
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, TypedDict, TypeVar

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
    from intriqo_agents.reasoning.engine import ReasoningEngine


ReadResult = TypeVar("ReadResult")


class EvidenceContext(TypedDict):
    items: list[EvidenceRecord]
    gaps: list[str]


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
        reasoning: ReasoningEngine | None = None,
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
        self.reasoning_receipt: dict[str, Any] | None = None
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
        self._intelligence_records: dict[str, str | None] = {}
        self._correlation_records: dict[str, str | None] = {}
        self._response_records: dict[str, str | None] = {}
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

    def _read(self, operation: str, callback: Callable[[], ReadResult]) -> ReadResult:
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

    def reasoning_read_budget(self, seconds: float) -> AbstractContextManager[None]:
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

    def get_correlation_context(self) -> EvidenceContext:
        from intriqo_agents.contracts.execution import AgentType
        from intriqo_agents.correlation.contracts import Finding
        from intriqo_agents.state.evidence import canonical_json_hash
        self._authorize("get_correlation_context")
        if self.context.agent.agent_type not in {AgentType.CORRELATION, AgentType.THREAT_INTEL} or not self.lease_verified:
            raise PermissionError("Correlation lease required")
        payload = self._read("get_correlation_context", lambda: self.__client.get_correlation_context(self.context.task.task_id, self.__token))
        if set(payload) != {"items", "gaps"} or not isinstance(payload["items"], list) or len(payload["items"]) > 8:
            raise ValueError("Invalid correlation context")
        records = []
        for attrs in payload["items"]:
            ref = "ev:v1:tool:correlation-finding:" + canonical_json_hash(attrs)
            parsed = Finding(evidence_ref=ref, **attrs)
            if parsed.incident_id != self.context.task.incident_id or parsed.event_id not in self._allowed_events:
                raise PermissionError("Foreign finding projection")
            record = EvidenceRecord(ref, "TOOL_RESULT", "DETERMINISTIC_TOOL", attrs)
            self._correlation_records[ref] = record.content_hash
            records.append(record)
        canonical_json(payload["gaps"])
        if not isinstance(payload["gaps"], list) or len(payload["gaps"]) > 16 or any(not isinstance(g,str) for g in payload["gaps"]):
            raise ValueError("Invalid context gaps")
        return {"items": records, "gaps": payload["gaps"]}

    def register_correlation_graph(self, record: EvidenceRecord) -> None:
        from intriqo_agents.contracts.execution import AgentType
        from intriqo_agents.correlation.contracts import Graph
        from intriqo_agents.state.evidence import canonical_json_hash
        self._authorize("cor_consistency")
        if self.context.agent.agent_type != AgentType.CORRELATION or not self.lease_verified:
            raise PermissionError("Correlation lease required")
        record = EvidenceRecord.from_dict(record.to_dict())
        attrs = record.to_dict()["attributes"]
        graph = Graph.model_validate(attrs)
        if (graph.task_id != self.context.task.task_id or graph.incident_id != self.context.task.incident_id
            or not set(graph.evidence_refs) <= self.authorized_evidence_refs
            or record.evidence_ref != "ev:v1:tool:correlation:" + canonical_json_hash(attrs)
            or record.kind != "TOOL_RESULT" or record.source_environment != "DETERMINISTIC_TOOL"):
            raise PermissionError("Invalid correlation graph scope")
        self._correlation_records[record.evidence_ref] = record.content_hash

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
        refs: dict[str, str | None] = {}
        allowed = {f"ev:v1:cp:event:{eid}" for eid in self._allowed_events}
        allowed.add(f"ev:v1:cp:incident:{self.context.task.incident_id}")
        allowed.update(self._intelligence_records)
        allowed.update(self._correlation_records)
        allowed.update(self._response_records)
        for item in result.evidence:
            record = EvidenceRecord.from_dict(item)
            if record.evidence_ref in self._intelligence_records and record.content_hash != self._intelligence_records[record.evidence_ref]:
                raise ValueError("Intelligence record changed after registration")
            if record.evidence_ref in self._correlation_records and record.content_hash != self._correlation_records[record.evidence_ref]:
                raise ValueError("Correlation evidence changed after registration")
            if record.evidence_ref in self._response_records and record.content_hash != self._response_records[record.evidence_ref]:
                raise ValueError("Response evidence changed after registration")
            if record.evidence_ref not in allowed:
                raise PermissionError("Evidence exceeds task-authorized references")
            if record.evidence_ref in refs and refs[record.evidence_ref] != record.content_hash:
                raise ValueError("Conflicting evidence reference")
            refs[record.evidence_ref] = record.content_hash
        from intriqo_agents.response.validation import validate_result as validate_response_result
        validate_response_result(result, self.context)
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
        persisted = self.persisted
        if persisted is None or any(
            persisted.get(key) != body.get(key)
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
        return persisted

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
            self.failure_category = None

    def persist_failure(self, status: ExecutionStatus, category: str) -> None:
        """Terminal receipt without resuming work after cancellation/deadline."""
        self.heartbeat.stop_and_join()
        expiry = self._expiry
        if (
            self.persisted is not None
            or self.heartbeat.unsafe
            or self.failure_category in {"LEASE_LOST", "SUBMISSION_UNCERTAIN"}
            or expiry is None
            or expiry <= datetime.now(timezone.utc)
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

    def register_intelligence_evidence(self, record: EvidenceRecord) -> None:
        from intriqo_agents.contracts.execution import AgentType
        from intriqo_agents.state.evidence import canonical_json_hash
        from intriqo_agents.threat_intel.contracts import IntelligenceEvidence
        self._authorize("ti_enrich")
        if self.context.agent.agent_type != AgentType.THREAT_INTEL or not self.lease_verified:
            raise PermissionError("Intelligence evidence requires a verified specialist")
        record = EvidenceRecord.from_dict(record.to_dict())
        attrs = record.to_dict()["attributes"]
        parsed = IntelligenceEvidence.model_validate(attrs)
        parents = {f"ev:v1:cp:event:{eid}" for eid in self._allowed_events}
        if (parsed.task_id != self.context.task.task_id or parsed.incident_id != self.context.task.incident_id
                or not set(parsed.parent_refs) <= parents or not set(parsed.indicator.evidence_refs) <= parents
                or record.kind != "TOOL_RESULT" or record.source_environment != "DETERMINISTIC_TOOL"
                or record.evidence_ref != "ev:v1:tool:threat-intel:" + canonical_json_hash(attrs)
                or len(self._intelligence_records) >= 60):
            raise PermissionError("Invalid intelligence evidence scope")
        self._intelligence_records[record.evidence_ref] = record.content_hash

    @property
    def authorized_evidence_refs(self) -> frozenset[str]:
        return frozenset({f"ev:v1:cp:event:{eid}" for eid in self._allowed_events}
                         | {f"ev:v1:cp:incident:{self.context.task.incident_id}"} | set(self._intelligence_records) | set(self._correlation_records) | set(self._response_records))

    def get_response_context(self) -> EvidenceContext:
        from intriqo_agents.contracts.execution import AgentType
        from intriqo_agents.response.contracts import FindingProjection
        from intriqo_agents.response.rules import PREFIX
        from intriqo_agents.state.evidence import canonical_json_hash
        self._authorize("get_response_context")
        if self.context.agent.agent_type != AgentType.RESPONSE or not self.lease_verified:
            raise PermissionError("Response lease required")
        payload = self._read("get_response_context", lambda: self.__client.get_response_context(self.context.task.task_id, self.__token))
        if set(payload) != {"items", "gaps"} or not isinstance(payload["items"],list) or len(payload["items"]) > 8:
            raise ValueError("Invalid response context")
        records = []
        for attrs in payload["items"]:
            parsed = FindingProjection.model_validate(attrs)
            if parsed.incident_id != self.context.task.incident_id or parsed.event_id not in self._allowed_events or parsed.upstream_task_id == self.context.task.task_id:
                raise PermissionError("Foreign response finding")
            record = EvidenceRecord(PREFIX + canonical_json_hash(attrs), "TOOL_RESULT", "DETERMINISTIC_TOOL", attrs)
            self._response_records[record.evidence_ref] = record.content_hash
            records.append(record)
        canonical_json(payload["gaps"])
        if not isinstance(payload["gaps"],list) or len(payload["gaps"]) > 16 or any(not isinstance(g,str) for g in payload["gaps"]):
            raise ValueError("Invalid response gaps")
        return {"items": records, "gaps": payload["gaps"]}

    def register_response_report(self, record: EvidenceRecord) -> None:
        from intriqo_agents.contracts.execution import AgentType
        from intriqo_agents.response.contracts import Report
        from intriqo_agents.response.rules import REPORT_PREFIX
        from intriqo_agents.state.evidence import canonical_json_hash
        self._authorize("response_assess")
        attrs = record.to_dict()["attributes"]
        report = Report.model_validate(attrs)
        if self.context.agent.agent_type != AgentType.RESPONSE or not self.lease_verified or report.task_id != self.context.task.task_id or report.incident_id != self.context.task.incident_id or not set(report.assessment.evidence_refs) <= self.authorized_evidence_refs or record.evidence_ref != REPORT_PREFIX + canonical_json_hash(attrs) or record.kind != "TOOL_RESULT" or record.source_environment != "DETERMINISTIC_TOOL":
            raise PermissionError("Invalid response report scope")
        self._response_records[record.evidence_ref] = record.content_hash
