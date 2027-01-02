"""Response specialist using the existing scoped lifecycle and finding persistence."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from intriqo_agents.contracts.execution import (
    AgentIdentity,
    AgentType,
    Capability,
    ExecutionContext,
)
from intriqo_agents.control_plane.client import ControlPlaneError
from intriqo_agents.investigation.evidence import (
    normalize_persisted_event,
    normalize_persisted_incident,
)
from intriqo_agents.orchestrator.adapters import RegisteredAgent
from intriqo_agents.response.contracts import Report
from intriqo_agents.response.rules import REPORT_PREFIX, build_report
from intriqo_agents.state.evidence import (
    Contradiction,
    EvidenceGap,
    EvidenceRecord,
    GroundingAssessment,
    canonical_json,
    canonical_json_hash,
)
from intriqo_agents.state.result import AgentResult

if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession


class ResponseAgent(RegisteredAgent):
    @property
    def identity(self) -> AgentIdentity:
        return AgentIdentity(
            "response_agent",
            AgentType.RESPONSE,
            "1.0.0",
            Capability(
                (AgentType.RESPONSE,),
                frozenset(
                    {
                        "get_task",
                        "get_event",
                        "get_incident",
                        "list_findings",
                        "submit_finding",
                        "renew_task_lease",
                        "get_response_context",
                        "response_assess",
                    }
                ),
            ),
        )

    def run(self, context: ExecutionContext, session: ScopedSession) -> AgentResult:
        created = datetime.now(timezone.utc).isoformat()
        incident = session.get_incident(context.task.incident_id)
        incident_record = normalize_persisted_incident(incident, collection_timestamp=created)
        events, projections, gaps = [], [], []
        ids = [context.task.event_ids[0]] + sorted(
            set(incident.get("linked_event_ids", [])) - {context.task.event_ids[0]}
        )
        if len(ids) > 4:
            gaps.append("EVENT_LIMIT: only four incident events assessed")
        total = len(canonical_json(incident_record.to_dict()).encode())
        for eid in ids[:4]:
            session.checkpoint()
            try:
                record = normalize_persisted_event(
                    session.get_event(eid), collection_timestamp=created
                )
                size = len(canonical_json(record.to_dict()).encode())
                if total + size > 20000:
                    gaps.append("EVENT_BYTE_LIMIT")
                    continue
                total += size
                events.append(record)
            except (ControlPlaneError, ValueError):
                gaps.append("EVENT_UNAVAILABLE:" + eid)
        try:
            upstream = session.get_response_context()
            gaps.extend(upstream["gaps"])
            for r in upstream["items"]:
                size = len(canonical_json(r.to_dict()).encode())
                if total + size > 40000:
                    gaps.append("FINDING_BYTE_LIMIT")
                    continue
                total += size
                projections.append(r)
        except ControlPlaneError:
            gaps.append("FINDING_CONTEXT_UNAVAILABLE")
        session._authorize("response_assess")
        report = Report.model_validate(
            build_report(
                context.task.task_id,
                incident,
                [r.to_dict() for r in events],
                [r.to_dict() for r in projections],
                created,
                "REQUESTED_SHARED_ENGINE" if session.reasoning else "NOT_PERFORMED_DISABLED",
                sorted(set(gaps))[:16],
            )
        )
        attrs = report.model_dump(mode="json")
        record = EvidenceRecord(
            REPORT_PREFIX + canonical_json_hash(attrs), "TOOL_RESULT", "DETERMINISTIC_TOOL", attrs
        )
        session.register_response_report(record)
        records = [incident_record, *events, *projections, record]
        refs = tuple(r.evidence_ref for r in records)
        grounding = GroundingAssessment(
            refs,
            gaps=tuple(
                EvidenceGap("response-gap-" + str(i), "INSUFFICIENT_EVIDENCE", g)
                for i, g in enumerate(report.assessment.gaps)
            ),
            contradictions=tuple(
                Contradiction(
                    "response-conflict-" + str(i),
                    "SOURCE_CONFLICT",
                    c,
                    (
                        record.evidence_ref,
                        next(
                            r.evidence_ref
                            for r in projections
                            if c in r.to_dict()["attributes"]["contradictions"]
                        ),
                    ),
                    "Unresolved upstream conflict; no containment authority.",
                    "MEDIUM",
                    "OPEN",
                )
                for i, c in enumerate(report.assessment.contradictions)
            ),
            deduplicated_evidence_count=len(refs),
        )
        return AgentResult(
            context.task.task_id,
            self.identity.agent_id,
            "INCONCLUSIVE",
            (report.strategy,),
            tuple(r.to_dict() for r in records),
            0.0,
            metadata={
                "grounding": grounding.to_dict(),
                "response": {
                    "schema_version": "response_receipt.v1",
                    "report_ref": record.evidence_ref,
                    "proposal_ids": [a.action_request_id for a in report.actions],
                    "classification": report.assessment.classification,
                    "policy_authorization": "NOT_EVALUATED",
                    "reasoning_mode": report.reasoning_mode,
                },
            },
            summary="Response proposals require independent review; no actions authorized or executed.",
        )
