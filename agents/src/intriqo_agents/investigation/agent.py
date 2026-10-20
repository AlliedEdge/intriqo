"""Investigation agent — specialized for incident investigation and evidence collection."""

from __future__ import annotations

import logging
import math
import os
import threading
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any

from intriqo_agents.contracts.security_event import SecurityEvent
from intriqo_agents.control_plane.client import ControlPlaneClient, ControlPlaneError
from intriqo_agents.core.agent import Agent
from intriqo_agents.investigation.evidence import (
    build_grounding_assessment,
    deduplicate_evidence,
    detect_contradictions,
    normalize_persisted_event,
    normalize_persisted_incident,
    normalize_related_event,
)
from intriqo_agents.state.evidence import (
    MAX_EVIDENCE_REFS,
    Contradiction,
    EvidenceGap,
    EvidenceRecord,
    GroundedConclusion,
    canonical_json_hash,
    event_evidence_ref,
)
from intriqo_agents.state.result import AgentResult
from intriqo_agents.state.task import AgentTask
from intriqo_agents.tools.base import Tool, ToolResult
from intriqo_agents.tools.control_plane import (
    GetEventTool,
    GetIncidentTool,
    GetRelatedEventsTool,
    GetTaskTool,
    SubmitFindingTool,
    UpdateTaskTool,
)
from intriqo_agents.tools.mock_tools import (
    HistoricalAlertsQueryTool,
    HostActivityQueryTool,
    NetworkFlowQueryTool,
)

logger = logging.getLogger("intriqo.agents.investigation")


DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 5.0
GROUNDING_SCHEMA_VERSION = "investigation_evidence.v1"


def _is_finite_number(value: Any) -> bool:
    """Return whether ``value`` is a finite JSON number, excluding booleans."""

    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def _first_present(payload: Mapping[str, Any], names: Sequence[str]) -> tuple[str, Any] | None:
    for name in names:
        if name in payload and payload[name] is not None:
            return name, payload[name]
    return None


class _LeaseHeartbeat:
    """Bounded lease-renewal worker for one remote task execution."""

    def __init__(
        self,
        client: ControlPlaneClient,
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


class _LeaseOwnershipLost(RuntimeError):
    """The worker can no longer prove ownership of the persisted task."""

    def __init__(self) -> None:
        super().__init__("Task lease renewal failed; execution is unsafe")


class InvestigationAgent(Agent):
    """Specialized cybersecurity agent focused on incident investigation and evidence collection.

    Investigation flow
    ──────────────────
    SecurityEvent → AgentTask → route by event_type → tool invocations → AgentResult

    All tool calls go through the Tool abstraction.  No direct database access,
    no shell execution, no unrestricted network calls.
    """

    def __init__(
        self,
        tools: Sequence[Tool] | Mapping[str, Tool] | None = None,
        *,
        heartbeat_interval: float | None = None,
    ) -> None:
        self._heartbeat_interval = heartbeat_interval
        if tools is None:
            default_tools: list[Tool] = [
                NetworkFlowQueryTool(),
                HistoricalAlertsQueryTool(),
                HostActivityQueryTool(),
            ]
            self._tools: dict[str, Tool] = {t.name: t for t in default_tools}
        elif isinstance(tools, Mapping):
            self._tools = dict(tools)
        else:
            self._tools = {t.name: t for t in tools}

    def execute_task(
        self,
        task_id: str,
        client: ControlPlaneClient | None = None,
        claim_token: str | None = None,
        heartbeat_interval: float | None = None,
    ) -> AgentResult:
        """Run one claimed persisted task through the Control Plane.

        A claim token is mandatory even when a caller supplies a client.  This
        keeps direct persisted-task execution on the same lease-enforced path
        as the poller and one-shot runner.
        """
        if not isinstance(claim_token, str) or not claim_token.strip():
            return AgentResult.failure(
                task_id,
                self.name,
                "A valid claim token is required for persisted task execution",
            )

        owned_client = client is None
        cp = client or ControlPlaneClient()
        heartbeat: _LeaseHeartbeat | None = None
        lease_unsafe = False
        try:
            task_data = GetTaskTool(cp).execute({"task_id": task_id})
            if not task_data.success:
                raise ControlPlaneError(task_data.error or "task retrieval failed")
            task_payload = task_data.data["task"]
            existing = cp.list_findings(task_id)
            if existing:
                return self._replay_persisted_finding(existing[0])

            interval = self._resolve_heartbeat_interval(task_payload, heartbeat_interval)
            heartbeat = _LeaseHeartbeat(cp, task_id, claim_token, interval)
            heartbeat.start()

            await_status = UpdateTaskTool(cp, claim_token).execute(
                {"task_id": task_id, "status": "IN_PROGRESS"}
            )
            if not await_status.success:
                raise ControlPlaneError(await_status.error or "task start failed")

            event_id = task_payload.get("event_id")
            incident_id = task_payload.get("incident_id")
            if (
                not isinstance(event_id, str)
                or not event_id.strip()
                or not isinstance(incident_id, str)
                or not incident_id.strip()
            ):
                raise ControlPlaneError("Investigation task must reference an event and incident")
            incident_result = GetIncidentTool(cp).execute({"incident_id": incident_id})
            if not incident_result.success:
                raise ControlPlaneError(incident_result.error or "incident retrieval failed")
            event_result = GetEventTool(cp).execute({"event_id": event_id})
            if not event_result.success:
                raise ControlPlaneError(event_result.error or "event retrieval failed")
            event = event_result.data["event"]
            incident = incident_result.data["incident"]
            event_record = normalize_persisted_event(event)
            incident_record = normalize_persisted_incident(incident)
            related_ids, relationship_gaps = self._linked_event_ids(
                incident,
                event_record=event_record,
                incident_record=incident_record,
            )
            related_events, related_gaps = self._retrieve_related_events(
                cp,
                related_ids,
                event_record=event_record,
                incident_record=incident_record,
            )
            evidence_records: list[EvidenceRecord] = [event_record, incident_record]
            for related_event in related_events:
                try:
                    evidence_records.append(normalize_related_event(related_event))
                except (TypeError, ValueError) as exc:
                    related_gaps.append(
                        self._evidence_gap(
                            kind="MISSING_RELATED_EVENT",
                            description=(
                                "A linked related event could not be normalized; "
                                "the unavailable record was not replaced with fabricated data."
                            ),
                            evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                            identity={"error": type(exc).__name__},
                        )
                    )
            evidence_records = list(deduplicate_evidence(evidence_records).evidence)
            local_event = SecurityEvent(
                id=event["event_id"], timestamp=datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00")),
                event_type="PORT_SCAN_DETECTED" if event["event_type"] == "PORT_SCAN" else event["event_type"],
                severity=event["severity"], source=event["source_address"], target=event["destination_address"],
                metadata={**event.get("details", {}), "incident_id": incident_id,
                          "related_event_ids": related_ids,
                          "related_event_count": len(related_events)},
            )
            local_task = AgentTask.from_dict({**task_payload, "security_event": local_event.to_dict()})
            evidence_gaps = (*relationship_gaps, *related_gaps)
            # Keep the historical one-argument extension hook usable by
            # subclasses (including long-running test/demo agents) while the
            # base implementation receives the persisted grounding context.
            if type(self)._investigate_control_plane_event is InvestigationAgent._investigate_control_plane_event:
                result = self._investigate_control_plane_event(
                    local_task,
                    evidence_records=evidence_records,
                    evidence_gaps=evidence_gaps,
                    linked_event_ids=tuple(related_ids),
                    task_event_id=event_id,
                    persisted_event=event,
                    persisted_incident=incident,
                )
            else:
                self._investigate_control_plane_event(local_task)
                result = self._investigate_grounded_event(
                    local_task,
                    evidence_records=evidence_records,
                    evidence_gaps=evidence_gaps,
                    linked_event_ids=tuple(related_ids),
                    task_event_id=event_id,
                    persisted_event=event,
                    persisted_incident=incident,
                )
            if heartbeat.unsafe:
                raise _LeaseOwnershipLost()
            # The heartbeat protects the long-running investigation.  Stop it
            # before the terminal write so a renewal racing with completion
            # cannot turn a finished task into an unsafe replay.
            heartbeat.stop_and_join()
            if heartbeat.unsafe:
                raise _LeaseOwnershipLost()
            finding = {
                "task_id": task_id,
                "agent_name": self.name,
                "status": result.status,
                "confidence": result.confidence,
                "findings": list(result.findings),
                "evidence": list(result.evidence),
                "summary": result.summary,
                "error": result.error,
                "finding_metadata": result.metadata,
                "event_id": event["event_id"],
                "incident_id": incident_id,
                # The event is the authoritative severity even when the
                # incident or a related event disagrees with it.
                "severity": event["severity"],
                "source": "ML" if event["event_type"] == "ML_ANOMALY" else "DETERMINISTIC",
                "provenance": self._finding_provenance(event, result.metadata),
            }
            submitted = SubmitFindingTool(cp, claim_token).execute({"finding": finding})
            if not submitted.success:
                raise ControlPlaneError(submitted.error or "finding submission failed")
            # The Control Plane finalizes the task transactionally with finding
            # submission.  No second completion write can be made safely after
            # that endpoint clears the claim token.
            return result
        except _LeaseOwnershipLost as exc:
            return AgentResult.failure(
                task_id,
                self.name,
                str(exc),
                metadata={"lease_unsafe": True},
            )
        except Exception as exc:  # noqa: BLE001 - failure is persisted, never silently swallowed
            lease_unsafe = heartbeat.unsafe if heartbeat is not None else False
            try:
                if not lease_unsafe:
                    UpdateTaskTool(cp, claim_token).execute(
                        {"task_id": task_id, "status": "FAILED"}
                    )
            except Exception:
                logger.exception("Could not mark task %s FAILED", task_id)
            details: dict[str, Any] = {"exception_type": type(exc).__name__}
            metadata: dict[str, Any] = {}
            if lease_unsafe:
                metadata["lease_unsafe"] = True
            return AgentResult.failure(
                task_id,
                self.name,
                str(exc),
                details,
                metadata=metadata,
            )
        finally:
            if heartbeat is not None:
                heartbeat.stop_and_join()
            if owned_client:
                cp.close()

    def _replay_persisted_finding(self, finding: Mapping[str, Any]) -> AgentResult:
        """Rehydrate a Control Plane finding without discarding its metadata.

        The HTTP finding shape calls the result metadata ``finding_metadata``
        while ``AgentResult.from_dict`` consumes ``metadata``.  A replay must
        bridge those names and retain the top-level provenance receipt as well
        as any metadata already returned by a compatibility endpoint.
        """

        payload = dict(finding)
        metadata: dict[str, Any] = {}
        existing_metadata = payload.get("metadata")
        if isinstance(existing_metadata, Mapping):
            metadata.update(existing_metadata)
        finding_metadata = payload.get("finding_metadata")
        if isinstance(finding_metadata, Mapping):
            for key, value in finding_metadata.items():
                metadata.setdefault(key, value)
        provenance = payload.get("provenance")
        if isinstance(provenance, Mapping):
            metadata.setdefault("provenance", dict(provenance))
        # This is the one intentional metadata update: it marks the returned
        # value as a replay while preserving every other persisted key.
        metadata["idempotent_replay"] = True
        payload["metadata"] = metadata
        return AgentResult.from_dict(payload)

    @staticmethod
    def _evidence_gap(
        *,
        kind: str,
        description: str,
        evidence_refs: Sequence[str],
        identity: Mapping[str, Any],
    ) -> EvidenceGap:
        gap_id = f"gap-{canonical_json_hash(identity)[:24]}"
        return EvidenceGap(
            gap_id=gap_id,
            kind=kind,
            description=description,
            evidence_refs=tuple(evidence_refs),
            status="OPEN",
            severity="MEDIUM",
        )

    def _linked_event_ids(
        self,
        incident: Mapping[str, Any],
        *,
        event_record: EvidenceRecord,
        incident_record: EvidenceRecord,
    ) -> tuple[list[str], list[EvidenceGap]]:
        """Read the incident relationship without inventing linked events."""

        raw_ids = incident.get("linked_event_ids")
        gaps: list[EvidenceGap] = []
        if raw_ids is None:
            gaps.append(
                self._evidence_gap(
                    kind="MISSING_FIELD",
                    description="Incident did not provide linked_event_ids.",
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={"incident_ref": incident_record.evidence_ref, "field": "linked_event_ids"},
                )
            )
            return [], gaps
        if isinstance(raw_ids, (str, bytes)) or not isinstance(raw_ids, Sequence):
            gaps.append(
                self._evidence_gap(
                    kind="MISSING_FIELD",
                    description="Incident linked_event_ids was not an array of event IDs.",
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={"incident_ref": incident_record.evidence_ref, "field": "linked_event_ids"},
                )
            )
            return [], gaps

        ids: list[str] = []
        invalid_count = 0
        for value in raw_ids:
            if not isinstance(value, str) or not value.strip():
                invalid_count += 1
                continue
            try:
                event_evidence_ref(value)
            except (TypeError, ValueError):
                invalid_count += 1
                continue
            if value not in ids:
                ids.append(value)
        if invalid_count:
            gaps.append(
                self._evidence_gap(
                    kind="MISSING_FIELD",
                    description="Incident contained one or more invalid linked event IDs.",
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={
                        "incident_ref": incident_record.evidence_ref,
                        "field": "linked_event_ids",
                        "invalid_count": invalid_count,
                    },
                )
            )
        max_related = max(MAX_EVIDENCE_REFS - 2, 0)
        if len(ids) > max_related:
            original_count = len(ids)
            ids = ids[:max_related]
            gaps.append(
                self._evidence_gap(
                    kind="SCOPE_GAP",
                    description=(
                        f"Incident linked {original_count} events; only the first "
                        f"{max_related} were collected within the evidence bound."
                    ),
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={
                        "incident_ref": incident_record.evidence_ref,
                        "field": "linked_event_ids",
                        "original_count": original_count,
                        "retained_count": max_related,
                    },
                )
            )
        return ids, gaps

    def _retrieve_related_events(
        self,
        client: ControlPlaneClient,
        related_ids: Sequence[str],
        *,
        event_record: EvidenceRecord,
        incident_record: EvidenceRecord,
    ) -> tuple[list[Mapping[str, Any]], list[EvidenceGap]]:
        """Retrieve only incident-linked events and record unavailable ones."""

        requested = list(related_ids)
        if not requested:
            return [], []
        related_result = GetRelatedEventsTool(client).execute({"event_ids": requested})
        if not related_result.success:
            return [], [
                self._evidence_gap(
                    kind="MISSING_RELATED_EVENT",
                    description=(
                        "Related event retrieval failed; only persisted event and incident "
                        "evidence are retained."
                    ),
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={
                        "incident_ref": incident_record.evidence_ref,
                        "related_ids": requested,
                        "error": related_result.error or "unknown",
                    },
                )
            ]

        raw_events = related_result.data.get("events")
        if isinstance(raw_events, (str, bytes)) or not isinstance(raw_events, Sequence):
            return [], [
                self._evidence_gap(
                    kind="MISSING_RELATED_EVENT",
                    description="Control Plane returned no usable related event array.",
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={"incident_ref": incident_record.evidence_ref, "related_ids": requested},
                )
            ]

        events: list[Mapping[str, Any]] = []
        returned_ids: set[str] = set()
        unusable_count = 0
        for raw_event in raw_events:
            if isinstance(raw_event, Mapping):
                raw_id = raw_event.get("event_id", raw_event.get("id"))
                if isinstance(raw_id, str) and raw_id in requested:
                    events.append(raw_event)
                    returned_ids.add(raw_id)
                else:
                    unusable_count += 1
            else:
                unusable_count += 1

        missing = [event_id for event_id in requested if event_id not in returned_ids]
        gaps = [
            self._evidence_gap(
                kind="MISSING_RELATED_EVENT",
                description=f"Related event {event_id} was not returned by the Control Plane.",
                evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                identity={
                    "incident_ref": incident_record.evidence_ref,
                    "related_event_id": event_id,
                },
            )
            for event_id in missing
        ]
        if unusable_count:
            gaps.append(
                self._evidence_gap(
                    kind="MISSING_RELATED_EVENT",
                    description="One or more related event responses were not objects.",
                    evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
                    identity={
                        "incident_ref": incident_record.evidence_ref,
                        "related_ids": requested,
                        "returned_count": len(raw_events),
                    },
                )
            )
        return events, gaps

    @staticmethod
    def _relationship_contradiction(
        *,
        event_record: EvidenceRecord,
        incident_record: EvidenceRecord,
        event_id: str,
        incident_id: str,
        linked_event_ids: Sequence[str],
    ) -> Contradiction | None:
        if event_id in linked_event_ids:
            return None
        identity = {
            "event_id": event_id,
            "incident_id": incident_id,
            "linked_event_ids": list(linked_event_ids),
        }
        contradiction_id = f"relationship-{canonical_json_hash(identity)[:24]}"
        return Contradiction(
            contradiction_id=contradiction_id,
            kind="DIRECT_CONFLICT",
            statement=(
                f"Task event {event_id} is not linked to incident {incident_id}."
            ),
            evidence_refs=(event_record.evidence_ref, incident_record.evidence_ref),
            rationale=(
                "The task references an event that is absent from the incident's "
                "persisted linked_event_ids relationship."
            ),
            severity="HIGH",
            status="OPEN",
        )

    @staticmethod
    def _finding_provenance(
        event: Mapping[str, Any], metadata: Mapping[str, Any]
    ) -> dict[str, Any]:
        details = event.get("details", {})
        if not isinstance(details, Mapping):
            details = {}
        grounding = metadata.get("grounding")
        grounding = grounding if isinstance(grounding, Mapping) else {}
        event_type = event.get("event_type")
        detection_source = (
            event.get("detection_source")
            or details.get("detection_source")
            or ("ML" if event_type == "ML_ANOMALY" else "DETERMINISTIC")
        )
        return {
            "event_type": event_type,
            "detection_source": detection_source,
            "detector": (
                details.get("detector")
                or details.get("detector_name")
                or event.get("detector")
            ),
            "collector": details.get("collector") or event.get("collector") or "control_plane",
            "collector_version": (
                details.get("collector_version")
                or event.get("collector_version")
                or "unknown"
            ),
            "source_environment": "CONTROL_PLANE",
            "evidence_refs": list(grounding.get("evidence_refs", [])),
            "grounding_schema_version": (
                grounding.get("schema_version") or GROUNDING_SCHEMA_VERSION
            ),
        }

    def _resolve_heartbeat_interval(
        self,
        task_payload: Mapping[str, Any],
        requested_interval: float | None,
    ) -> float:
        configured = requested_interval
        if configured is None:
            configured = self._heartbeat_interval
        if configured is None:
            raw_configured = os.environ.get("INTRIQO_AGENT_HEARTBEAT_SECONDS")
            if raw_configured:
                try:
                    configured = float(raw_configured)
                except ValueError:
                    configured = None
        remaining: float | None = None
        raw_expiry = task_payload.get("claim_expires_at")
        if isinstance(raw_expiry, str):
            try:
                expiry = datetime.fromisoformat(raw_expiry.replace("Z", "+00:00"))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                remaining = (expiry - datetime.now(timezone.utc)).total_seconds()
            except ValueError:
                remaining = None
        if configured is not None and math.isfinite(configured) and configured > 0:
            if remaining is not None and remaining > 0:
                return max(min(configured, remaining / 3.0), 0.01)
            return configured
        if remaining is not None and remaining > 0:
            return max(min(remaining / 3.0, DEFAULT_HEARTBEAT_INTERVAL_SECONDS), 0.01)
        return DEFAULT_HEARTBEAT_INTERVAL_SECONDS

    def _investigate_control_plane_event(
        self,
        task: AgentTask,
        *,
        evidence_records: Sequence[EvidenceRecord] | None = None,
        evidence_gaps: Sequence[EvidenceGap] = (),
        linked_event_ids: Sequence[str] = (),
        task_event_id: str | None = None,
        persisted_event: Mapping[str, Any] | None = None,
        persisted_incident: Mapping[str, Any] | None = None,
    ) -> AgentResult:
        """Analyze detector details returned by the Control Plane.

        Calls without ``evidence_records`` retain the historical local/demo
        behavior.  Persisted execution supplies normalized records and is
        routed through the grounded path below.
        """

        event = task.security_event
        if evidence_records is not None:
            if persisted_event is None or persisted_incident is None:
                return AgentResult.failure(
                    task_id=task.task_id,
                    agent_name=self.name,
                    error_message="Persisted grounding requires event and incident records",
                )
            return self._investigate_grounded_event(
                task,
                evidence_records=evidence_records,
                evidence_gaps=evidence_gaps,
                linked_event_ids=linked_event_ids,
                task_event_id=task_event_id,
                persisted_event=persisted_event,
                persisted_incident=persisted_incident,
            )
        if event.event_type in {"PORT_SCAN", "PORT_SCAN_DETECTED", "UDP_SCAN"}:
            return self._investigate_port_scan_details(task)
        if event.event_type == "SYN_FLOOD":
            return self._investigate_syn_flood(task)
        if event.event_type == "ML_ANOMALY":
            return self._investigate_ml_anomaly(task)
        return self.execute(task)

    def _grounded_result(
        self,
        task: AgentTask,
        *,
        finding_type: str,
        evidence_records: Sequence[EvidenceRecord],
        evidence_gaps: Sequence[EvidenceGap],
        base_status: str,
        base_confidence: float,
        findings: Sequence[str],
        summary: str,
        statement: str | None = None,
        rationale: str | None = None,
        conclusion_kind: str = "THREAT_ACTIVITY",
        metadata: Mapping[str, Any] | None = None,
        extra_contradictions: Sequence[Contradiction] = (),
        include_conclusion: bool = True,
        error: Mapping[str, Any] | None = None,
    ) -> AgentResult:
        """Attach a bounded v1 assessment to a remote investigation result."""

        deduplicated = deduplicate_evidence(evidence_records)
        retained = deduplicated.evidence
        contradictions = list(detect_contradictions(retained))
        known_contradictions = {item.contradiction_id for item in contradictions}
        for contradiction in extra_contradictions:
            if contradiction.contradiction_id not in known_contradictions:
                contradictions.append(contradiction)
                known_contradictions.add(contradiction.contradiction_id)
        contradictions.sort(key=lambda item: item.contradiction_id)

        if base_status == "FAILED":
            final_status = "FAILED"
            final_confidence = 0.0
        elif contradictions:
            # A relationship/severity conflict must never be represented as a
            # high-confidence confirmation, even when detector metrics pass.
            final_status = "INCONCLUSIVE"
            final_confidence = min(float(base_confidence), 0.25)
        elif evidence_gaps or base_status == "INCONCLUSIVE":
            final_status = "INCONCLUSIVE"
            final_confidence = min(float(base_confidence), 0.50)
        else:
            final_status = "SUCCESS"
            final_confidence = float(base_confidence)

        conclusions: list[GroundedConclusion] = []
        if include_conclusion and final_status != "FAILED":
            conclusion_status = "SUPPORTED" if final_status == "SUCCESS" else "INCONCLUSIVE"
            conclusion_identity = {
                "task_id": task.task_id,
                "finding_type": finding_type,
            }
            conclusion = GroundedConclusion(
                conclusion_id=f"conclusion-{canonical_json_hash(conclusion_identity)[:24]}",
                kind=conclusion_kind,
                statement=statement or summary,
                evidence_refs=tuple(record.evidence_ref for record in retained),
                rationale=rationale or "The conclusion is derived from normalized persisted evidence.",
                confidence=final_confidence,
                severity=task.security_event.severity,
                status=conclusion_status,
            )
            conclusions.append(conclusion)

        assessment = build_grounding_assessment(
            retained,
            conclusions=conclusions,
            gaps=evidence_gaps,
            contradictions=contradictions,
        )
        result_metadata = dict(metadata or {})
        result_metadata["finding_type"] = finding_type
        result_metadata["grounding"] = assessment.to_dict()
        result_error = dict(error) if error is not None else None
        return AgentResult(
            task_id=task.task_id,
            agent_name=self.name,
            status=final_status,
            findings=tuple(findings),
            evidence=tuple(record.to_dict() for record in retained),
            confidence=final_confidence,
            summary=summary,
            metadata=result_metadata,
            error=result_error,
        )

    def _investigate_grounded_event(
        self,
        task: AgentTask,
        *,
        evidence_records: Sequence[EvidenceRecord],
        evidence_gaps: Sequence[EvidenceGap],
        linked_event_ids: Sequence[str],
        task_event_id: str | None,
        persisted_event: Mapping[str, Any],
        persisted_incident: Mapping[str, Any],
    ) -> AgentResult:
        event = task.security_event
        event_record = next(
            (record for record in evidence_records if record.kind == "EVENT"), None
        )
        incident_record = next(
            (record for record in evidence_records if record.kind == "INCIDENT"), None
        )
        if event_record is None or incident_record is None:
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name=self.name,
                error_message="Persisted grounding is missing event or incident evidence",
            )
        relationship = self._relationship_contradiction(
            event_record=event_record,
            incident_record=incident_record,
            event_id=task_event_id or event.id,
            incident_id=str(persisted_incident.get("incident_id", "unknown")),
            linked_event_ids=linked_event_ids,
        )
        extra_contradictions = (relationship,) if relationship is not None else ()

        if event.event_type in {"PORT_SCAN", "PORT_SCAN_DETECTED", "UDP_SCAN"}:
            return self._investigate_grounded_port_scan(
                task,
                evidence_records=evidence_records,
                evidence_gaps=evidence_gaps,
                extra_contradictions=extra_contradictions,
                persisted_event=persisted_event,
            )
        if event.event_type == "SYN_FLOOD":
            return self._investigate_grounded_syn_flood(
                task,
                evidence_records=evidence_records,
                evidence_gaps=evidence_gaps,
                extra_contradictions=extra_contradictions,
                persisted_event=persisted_event,
            )
        if event.event_type == "ML_ANOMALY":
            return self._investigate_grounded_ml_anomaly(
                task,
                evidence_records=evidence_records,
                evidence_gaps=evidence_gaps,
                extra_contradictions=extra_contradictions,
                persisted_event=persisted_event,
            )

        return self._grounded_result(
            task,
            finding_type="UNSUPPORTED_EVENT",
            evidence_records=evidence_records,
            evidence_gaps=evidence_gaps,
            base_status="FAILED",
            base_confidence=0.0,
            findings=(),
            summary=f"Event type '{event.event_type}' is not supported by {self.name}",
            metadata={"unsupported_event_type": event.event_type},
            extra_contradictions=extra_contradictions,
            include_conclusion=False,
            error={
                "message": f"Event type '{event.event_type}' is not supported by {self.name}",
                "unsupported_event_type": event.event_type,
            },
        )

    @staticmethod
    def _integer_metric(
        details: Mapping[str, Any], names: Sequence[str], *, minimum: int = 0
    ) -> tuple[int | None, str | None, str | None]:
        selected = _first_present(details, names)
        if selected is None:
            return None, None, f"missing {names[0]}"
        name, value = selected
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            return None, name, f"invalid {name}"
        return value, name, None

    @staticmethod
    def _float_metric(
        details: Mapping[str, Any], names: Sequence[str], *, minimum: float = 0.0, maximum: float | None = None
    ) -> tuple[float | None, str | None, str | None]:
        selected = _first_present(details, names)
        if selected is None:
            return None, None, f"missing {names[0]}"
        name, value = selected
        if not _is_finite_number(value) or float(value) < minimum:
            return None, name, f"invalid {name}"
        normalized = float(value)
        if maximum is not None and normalized > maximum:
            return None, name, f"invalid {name}"
        return normalized, name, None

    @staticmethod
    def _alias_conflict(
        details: Mapping[str, Any], names: Sequence[str], label: str
    ) -> str | None:
        values = [details[name] for name in names if name in details and details[name] is not None]
        if len(values) > 1 and any(value != values[0] for value in values[1:]):
            return f"inconsistent {label} aliases"
        return None

    def _investigate_grounded_port_scan(
        self,
        task: AgentTask,
        *,
        evidence_records: Sequence[EvidenceRecord],
        evidence_gaps: Sequence[EvidenceGap],
        extra_contradictions: Sequence[Contradiction],
        persisted_event: Mapping[str, Any],
    ) -> AgentResult:
        details = persisted_event.get("details", {})
        issues: list[str] = []
        if not isinstance(details, Mapping):
            details = {}
            issues.append("missing details object")

        for names, label in (
            (("targeted_ports", "ports"), "targeted port"),
            (
                ("unique_destination_ports", "unique_port_count", "scanned_ports"),
                "unique port count",
            ),
            (("connection_attempts", "attempts"), "connection attempts"),
            (("scan_threshold", "threshold", "detection_threshold"), "scan threshold"),
        ):
            conflict = self._alias_conflict(details, names, label)
            if conflict:
                issues.append(conflict)

        ports_entry = _first_present(details, ("targeted_ports", "ports", "scanned_ports"))
        count_entry = _first_present(
            details,
            ("unique_destination_ports", "unique_port_count", "scanned_ports"),
        )
        ports: list[int] | None = None
        unique_count: int | None = None
        if ports_entry is not None:
            _, raw_ports = ports_entry
            if isinstance(raw_ports, (list, tuple)):
                if not raw_ports:
                    issues.append("targeted port list is empty")
                elif all(
                    isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
                    for port in raw_ports
                ):
                    ports = list(raw_ports)
                    unique_count = len(set(ports))
                else:
                    issues.append("targeted_ports contains an invalid port")
            elif isinstance(raw_ports, int) and not isinstance(raw_ports, bool) and raw_ports > 0:
                # A persisted integer is a count, not permission to fabricate
                # a list of port numbers.
                unique_count = raw_ports
            else:
                issues.append("targeted_ports is not a valid port list or count")

        explicit_count: int | None = None
        if count_entry is not None:
            count_name, raw_count = count_entry
            if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count > 0:
                explicit_count = raw_count
            else:
                issues.append(f"invalid {count_name}")
        if explicit_count is not None:
            if unique_count is not None and explicit_count != unique_count:
                issues.append("unique port count disagrees with targeted ports")
            unique_count = explicit_count
        if unique_count is None:
            issues.append("missing unique port count")

        attempts, _, attempts_error = self._integer_metric(
            details, ("connection_attempts", "attempts"), minimum=1
        )
        threshold, _, threshold_error = self._integer_metric(
            details, ("scan_threshold", "threshold", "detection_threshold"), minimum=1
        )
        if attempts_error:
            issues.append(attempts_error)
        if threshold_error:
            issues.append(threshold_error)
        if unique_count is not None and attempts is not None and attempts < unique_count:
            issues.append("connection_attempts is below the unique port count")
        if unique_count is not None and threshold is not None and unique_count < threshold:
            issues.append("unique port count is below the scan threshold")
        if attempts is not None and threshold is not None and attempts < threshold:
            issues.append("connection_attempts is below the scan threshold")

        complete_ports = ports is not None
        base_status = "SUCCESS" if not issues else "INCONCLUSIVE"
        base_confidence = 0.95 if complete_ports else 0.70
        if issues:
            base_confidence = 0.50
        count_text = str(unique_count) if unique_count is not None else "unknown"
        attempts_text = str(attempts) if attempts is not None else "unknown"
        threshold_text = str(threshold) if threshold is not None else "unknown"
        finding_type = "PORT_SCAN_ANALYSIS"
        if base_status == "SUCCESS":
            findings = (
                f"PORT_SCAN_ANALYSIS: {task.security_event.source} targeted {count_text} unique ports on {task.security_event.target}.",
                f"Observed {attempts_text} connection attempts (threshold {threshold_text}).",
            )
            summary = f"Port scan evidence supports activity from {task.security_event.source} to {task.security_event.target}."
            statement = (
                f"Persisted evidence supports a {task.security_event.event_type} from "
                f"{task.security_event.source} targeting {task.security_event.target}."
            )
            rationale = (
                "The persisted event supplies validated port coverage, attempts, and "
                "threshold metrics without synthesizing individual ports."
            )
        else:
            findings = (
                "PORT_SCAN_ANALYSIS: persisted port metrics are inconclusive.",
                f"Metric validation gaps: {', '.join(issues)}.",
            )
            summary = "Port scan investigation is inconclusive because persisted metrics are incomplete or inconsistent."
            statement = "Persisted port-scan evidence is inconclusive."
            rationale = (
                "Required port, threshold, and attempt metrics were missing, invalid, "
                "or inconsistent; no confirmation is emitted."
            )
        return self._grounded_result(
            task,
            finding_type=finding_type,
            evidence_records=evidence_records,
            evidence_gaps=evidence_gaps,
            base_status=base_status,
            base_confidence=base_confidence,
            findings=findings,
            summary=summary,
            statement=statement,
            rationale=rationale,
            metadata={
                "recommendation": "Investigate source host and apply response policy.",
                "metric_validation": {
                    "targeted_ports_present": complete_ports,
                    "unique_port_count": unique_count,
                    "connection_attempts": attempts,
                    "scan_threshold": threshold,
                    "issues": issues,
                },
            },
            extra_contradictions=extra_contradictions,
        )

    def _investigate_grounded_syn_flood(
        self,
        task: AgentTask,
        *,
        evidence_records: Sequence[EvidenceRecord],
        evidence_gaps: Sequence[EvidenceGap],
        extra_contradictions: Sequence[Contradiction],
        persisted_event: Mapping[str, Any],
    ) -> AgentResult:
        details = persisted_event.get("details", {})
        issues: list[str] = []
        if not isinstance(details, Mapping):
            details = {}
            issues.append("missing details object")

        for names, label in (
            (("initial_syn_attempts", "connection_attempts", "attempts"), "SYN attempts"),
            (("incomplete_handshakes", "incomplete_handshake_count"), "incomplete handshakes"),
            (("rate_per_second", "observed_rate"), "SYN rate"),
            (("minimum_syn_attempts", "minimum_attempts"), "minimum SYN attempts"),
        ):
            conflict = self._alias_conflict(details, names, label)
            if conflict:
                issues.append(conflict)

        attempts, _, attempts_error = self._integer_metric(
            details, ("initial_syn_attempts", "connection_attempts", "attempts"), minimum=1
        )
        incomplete, _, incomplete_error = self._integer_metric(
            details, ("incomplete_handshakes", "incomplete_handshake_count"), minimum=0
        )
        ratio, _, ratio_error = self._float_metric(
            details, ("incomplete_ratio",), minimum=0.0, maximum=1.0
        )
        rate, _, rate_error = self._float_metric(
            details, ("rate_per_second", "observed_rate"), minimum=0.0
        )
        for error in (attempts_error, incomplete_error, ratio_error, rate_error):
            if error:
                issues.append(error)
        if attempts is not None and incomplete is not None:
            if incomplete > attempts:
                issues.append("incomplete handshakes exceed attempts")
            if incomplete == 0:
                issues.append("incomplete handshakes provide no positive proof")
        if attempts is not None and ratio is not None and incomplete is not None:
            expected_ratio = incomplete / attempts
            if abs(ratio - expected_ratio) > 0.01:
                issues.append("incomplete_ratio disagrees with attempts and incomplete handshakes")
        if rate is not None and rate <= 0:
            issues.append("rate_per_second provides no positive proof")

        threshold_values: dict[str, int | float] = {}
        threshold_specs = (
            ("minimum_syn_attempts", ("minimum_syn_attempts", "minimum_attempts"), "int", 1),
            ("minimum_rate_per_second", ("minimum_rate_per_second",), "float", 0),
            ("minimum_incomplete_handshakes", ("minimum_incomplete_handshakes",), "int", 1),
            ("incomplete_ratio_threshold", ("incomplete_ratio_threshold",), "ratio", 0),
        )
        for label, names, kind, minimum in threshold_specs:
            selected = _first_present(details, names)
            if selected is None:
                issues.append(f"missing {label}")
                continue
            _, value = selected
            if kind == "int":
                if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                    issues.append(f"invalid {label}")
                else:
                    threshold_values[label] = value
            elif kind == "float":
                if not _is_finite_number(value) or float(value) < minimum:
                    issues.append(f"invalid {label}")
                else:
                    threshold_values[label] = float(value)
            else:
                if not _is_finite_number(value) or not 0.0 <= float(value) <= 1.0:
                    issues.append(f"invalid {label}")
                else:
                    threshold_values[label] = float(value)

        if (
            attempts is not None
            and "minimum_syn_attempts" in threshold_values
            and attempts < threshold_values["minimum_syn_attempts"]
        ):
            issues.append("attempts are below the available SYN threshold")
        if (
            rate is not None
            and "minimum_rate_per_second" in threshold_values
            and rate < threshold_values["minimum_rate_per_second"]
        ):
            issues.append("rate is below the available SYN threshold")
        if (
            incomplete is not None
            and "minimum_incomplete_handshakes" in threshold_values
            and incomplete < threshold_values["minimum_incomplete_handshakes"]
        ):
            issues.append("incomplete handshakes are below the available SYN threshold")
        if (
            ratio is not None
            and "incomplete_ratio_threshold" in threshold_values
            and ratio < threshold_values["incomplete_ratio_threshold"]
        ):
            issues.append("incomplete ratio is below the available SYN threshold")

        destination_port = details.get("destination_port")
        if destination_port is None:
            issues.append("missing destination_port")
        elif (
            isinstance(destination_port, bool)
            or not isinstance(destination_port, int)
            or not 1 <= destination_port <= 65535
        ):
            issues.append("invalid destination_port")

        complete_thresholds = len(threshold_values) == len(threshold_specs)
        base_status = "SUCCESS" if not issues else "INCONCLUSIVE"
        base_confidence = 0.95 if complete_thresholds else 0.70
        if issues:
            base_confidence = 0.50
        if base_status == "SUCCESS":
            findings = (
                f"SYN_FLOOD_ANALYSIS: incomplete handshakes observed from {task.security_event.source} to {task.security_event.target}.",
                f"Observed {incomplete} incomplete handshakes from {attempts} attempts at {rate} per second.",
            )
            summary = f"SYN flood evidence supports activity from {task.security_event.source} to {task.security_event.target}."
            statement = (
                f"Persisted evidence supports SYN flood activity from {task.security_event.source} "
                f"to {task.security_event.target}."
            )
            rationale = (
                "Attempts, incomplete handshakes, their ratio, rate, and every available "
                "detector threshold are mutually consistent."
            )
        else:
            findings = (
                "SYN_FLOOD_ANALYSIS: persisted SYN metrics are inconclusive.",
                f"Metric validation gaps: {', '.join(issues)}.",
            )
            summary = "SYN flood investigation is inconclusive because persisted metrics are incomplete or inconsistent."
            statement = "Persisted SYN-flood evidence is inconclusive."
            rationale = (
                "Required attempts, incomplete handshakes, ratio, and rate values were "
                "missing, invalid, or inconsistent; zero/default values are not treated as proof."
            )
        return self._grounded_result(
            task,
            finding_type="SYN_FLOOD_ANALYSIS",
            evidence_records=evidence_records,
            evidence_gaps=evidence_gaps,
            base_status=base_status,
            base_confidence=base_confidence,
            findings=findings,
            summary=summary,
            statement=statement,
            rationale=rationale,
            metadata={
                "metric_validation": {
                    "destination_port": destination_port,
                    "attempts": attempts,
                    "incomplete_handshakes": incomplete,
                    "incomplete_ratio": ratio,
                    "rate_per_second": rate,
                    "available_thresholds": threshold_values,
                    "issues": issues,
                }
            },
            extra_contradictions=extra_contradictions,
        )

    def _investigate_grounded_ml_anomaly(
        self,
        task: AgentTask,
        *,
        evidence_records: Sequence[EvidenceRecord],
        evidence_gaps: Sequence[EvidenceGap],
        extra_contradictions: Sequence[Contradiction],
        persisted_event: Mapping[str, Any],
    ) -> AgentResult:
        details = persisted_event.get("details", {})
        details = details if isinstance(details, Mapping) else {}
        raw_result = details.get("result")
        receipt_source = raw_result if isinstance(raw_result, Mapping) else details
        allowed = (
            "flow_id",
            "anomaly_score",
            "threshold",
            "model_version",
            "model_sha256",
            "threshold_sha256",
            "feature_schema_version",
            "detector",
            "engine_instance_id",
        )
        receipt = {key: receipt_source[key] for key in allowed if key in receipt_source}
        flow_id = receipt.get("flow_id", "unknown")
        score = receipt.get("anomaly_score")
        threshold = receipt.get("threshold")
        return self._grounded_result(
            task,
            finding_type="ML_ANOMALY_REVIEW",
            evidence_records=evidence_records,
            evidence_gaps=evidence_gaps,
            base_status="SUCCESS",
            base_confidence=0.75,
            findings=(
                f"ML anomaly receipt reviewed for flow {flow_id} with score {score!r} against threshold {threshold!r}.",
            ),
            summary="ML anomaly receipt reviewed without changing the locked detector decision.",
            metadata={"experimental": True, "detector_receipt": receipt},
            extra_contradictions=extra_contradictions,
            include_conclusion=False,
        )

    def _investigate_port_scan_details(self, task: AgentTask) -> AgentResult:
        """Build port-scan evidence directly from the persisted event receipt."""
        event = task.security_event
        details = event.metadata
        ports = details.get("targeted_ports") or details.get("ports") or []
        if isinstance(ports, int):
            ports = list(range(1, ports + 1))
        attempts = details.get("connection_attempts", details.get("attempts", len(ports)))
        threshold = details.get("scan_threshold", details.get("threshold", 10))
        count = len(set(ports)) if ports else details.get("unique_destination_ports", attempts)
        evidence = [{"type": "port_scan_analysis", "source_ip": event.source,
                     "destination_ip": event.target, "targeted_ports": list(ports),
                     "unique_port_count": count, "connection_attempts": attempts,
                     "scan_threshold": threshold, "severity": event.severity,
                     "timestamp": event.timestamp.isoformat(),
                     "detector_name": details.get("detector_name", details.get("detector", "PortScanDetector"))}]
        return AgentResult.success(
            task_id=task.task_id, agent_name=self.name,
            findings=[f"PORT_SCAN_ANALYSIS: {event.source} targeted {count} unique ports on {event.target}.",
                      f"Observed {attempts} connection attempts (threshold {threshold})."],
            evidence=evidence, confidence=0.95,
            summary=f"Port scan confirmed from {event.source} to {event.target}.",
            metadata={"finding_type": "PORT_SCAN_ANALYSIS", "recommendation": "Investigate source host and apply response policy."},
        )

    def _investigate_syn_flood(self, task: AgentTask) -> AgentResult:
        """Build bounded SYN-flood evidence from detector metadata only."""
        event = task.security_event
        details = event.metadata
        destination_port = details.get("destination_port")
        attempts = details.get("initial_syn_attempts", details.get("connection_attempts", 0))
        incomplete = details.get("incomplete_handshakes", 0)
        rate = details.get("rate_per_second", details.get("observed_rate", 0.0))
        ratio = details.get("incomplete_ratio")
        evidence = [{
            "type": "syn_flood_analysis",
            "source_ip": event.source,
            "destination_ip": event.target,
            "destination_port": destination_port,
            "syn_count": attempts,
            "incomplete_handshake_count": incomplete,
            "observed_rate_per_second": rate,
            "incomplete_ratio": ratio,
            "window_seconds": details.get("window_seconds"),
            "detector_name": details.get("detector", "syn_flood"),
            "severity": event.severity,
            "timestamp": event.timestamp.isoformat(),
        }]
        return AgentResult.success(
            task_id=task.task_id,
            agent_name=self.name,
            findings=[
                f"SYN flood indicators observed from {event.source} to {event.target}.",
                f"Observed {incomplete} incomplete handshakes over {destination_port or 'the reported'} destination port.",
            ],
            evidence=evidence,
            confidence=0.95,
            summary=f"SYN flood indicators confirmed from {event.source} to {event.target}.",
            metadata={"finding_type": "SYN_FLOOD_ANALYSIS"},
        )

    def _investigate_ml_anomaly(self, task: AgentTask) -> AgentResult:
        """Preserve the ML detector receipt as structured, payload-free evidence."""
        event = task.security_event
        details = event.metadata
        raw_result = details.get("result")
        result = raw_result if isinstance(raw_result, dict) else details
        allowed = (
            "flow_id", "anomaly_score", "threshold", "model_version", "model_sha256",
            "threshold_sha256", "feature_schema_version", "detector", "engine_instance_id",
        )
        evidence = [{
            "type": "ml_anomaly_analysis",
            "event_type": "ML_ANOMALY",
            **{key: result[key] for key in allowed if key in result},
            "detection_source": "ML",
            "severity": event.severity,
            "source_ip": event.source,
            "destination_ip": event.target,
            "timestamp": event.timestamp.isoformat(),
        }]
        score = result.get("anomaly_score")
        threshold = result.get("threshold")
        return AgentResult.success(
            task_id=task.task_id,
            agent_name=self.name,
            findings=[f"ML anomaly receipt reviewed for flow {result.get('flow_id', 'unknown')} with score {score!r} against threshold {threshold!r}."],
            evidence=evidence,
            confidence=0.75,
            summary="ML anomaly receipt reviewed without changing the locked detector decision.",
            metadata={"finding_type": "ML_ANOMALY_REVIEW", "experimental": True},
        )

    @property
    def name(self) -> str:
        return "investigation_agent"

    @property
    def capabilities(self) -> frozenset[str]:
        return frozenset({"investigation", "network_investigation"})

    def execute(self, task: AgentTask) -> AgentResult:
        """Investigate a security event specified in the AgentTask."""
        if not isinstance(task, AgentTask):
            raise TypeError(
                f"InvestigationAgent expects an AgentTask, received {type(task).__name__}"
            )

        event = task.security_event
        logger.info(
            "Agent '%s' beginning investigation task_id='%s' event_type='%s' source='%s' target='%s'",
            self.name, task.task_id, event.event_type, event.source, event.target,
        )

        try:
            if event.event_type in {"PORT_SCAN", "PORT_SCAN_DETECTED", "UDP_SCAN"}:
                return self._investigate_port_scan(task)
            if event.event_type == "SYN_FLOOD":
                return self._investigate_syn_flood(task)
            if event.event_type == "ML_ANOMALY":
                return self._investigate_ml_anomaly(task)

            logger.warning("Event type '%s' not yet handled by %s", event.event_type, self.name)
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name=self.name,
                error_message=f"Event type '{event.event_type}' is not supported by {self.name}",
                error_details={"unsupported_event_type": event.event_type},
            )
        except Exception as exc:
            logger.exception(
                "Unhandled error in agent '%s' on task '%s'",
                self.name, task.task_id,
            )
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name=self.name,
                error_message=f"Investigation execution failed: {exc}",
                error_details={"exception_type": type(exc).__name__, "details": str(exc)},
            )

    def _investigate_port_scan(self, task: AgentTask) -> AgentResult:
        """Execute a port-scan investigation using network telemetry tools."""
        event = task.security_event
        tool_name = "query_network_flows"
        tool = self._tools.get(tool_name)

        if tool is None:
            logger.error("Required tool '%s' not registered with %s", tool_name, self.name)
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name=self.name,
                error_message=f"Required tool '{tool_name}' is not available",
                error_details={"missing_tool": tool_name},
            )

        tool_result: ToolResult = tool.execute({
            "source_ip": event.source,
            "target_ip": event.target,
            "limit": 100,
        })

        if not tool_result.success:
            logger.warning("Tool '%s' returned failure: %s", tool_name, tool_result.error)
            return AgentResult.failure(
                task_id=task.task_id,
                agent_name=self.name,
                error_message=f"Tool execution failed for '{tool_name}': {tool_result.error}",
                error_details={
                    "tool": tool_name,
                    "error": tool_result.error,
                    "metadata": tool_result.metadata,
                },
            )

        flows = tool_result.data.get("flows", [])
        if not flows:
            logger.info("No network flows found between %s and %s", event.source, event.target)
            return AgentResult(
                task_id=task.task_id,
                agent_name=self.name,
                status="INCONCLUSIVE",
                findings=(
                    (
                        f"No matching network flows found for source {event.source} "
                        f"targeting {event.target}"
                    ),
                ),
                evidence=(),
                confidence=0.5,
                summary=(
                    f"Investigation inconclusive: No network flow evidence found between "
                    f"{event.source} and {event.target}."
                ),
                metadata={"queried_flows": 0},
            )

        ports = sorted({f["dst_port"] for f in flows if "dst_port" in f})
        total_packets = sum(f.get("packet_count", 0) for f in flows)
        total_bytes   = sum(f.get("byte_count", 0) for f in flows)

        findings = [
            f"Observed {len(flows)} suspicious connection attempts from {event.source} to {event.target}.",
            (
                f"Attacker probed {len(ports)} distinct destination ports: "
                f"{ports[:10]}{'...' if len(ports) > 10 else ''}."
            ),
        ]
        evidence = [
            {"type": "port_distribution", "distinct_port_count": len(ports), "ports": ports},
            {
                "type": "flow_telemetry_aggregate",
                "total_flows": len(flows),
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "sample_flow_ids": [f.get("flow_id") for f in flows[:5]],
            },
        ]
        confidence = 0.95 if len(ports) >= 5 else 0.70

        return AgentResult.success(
            task_id=task.task_id,
            agent_name=self.name,
            findings=findings,
            evidence=evidence,
            confidence=confidence,
            summary=(
                f"Port scan confirmed: source {event.source} scanned "
                f"{len(ports)} ports on {event.target}."
            ),
            metadata={
                "tool_used": tool_name,
                "flow_count": len(flows),
                "scanned_ports_count": len(ports),
            },
        )
