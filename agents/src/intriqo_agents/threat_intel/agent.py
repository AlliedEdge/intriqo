"""Real deterministic specialist; optional reasoning is supplied by ScopedSession."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable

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
from intriqo_agents.state.evidence import (
    Contradiction,
    EvidenceGap,
    EvidenceRecord,
    GroundingAssessment,
    canonical_json_hash,
)
from intriqo_agents.state.result import AgentResult
from intriqo_agents.threat_intel.analysis import assess
from intriqo_agents.threat_intel.contracts import TI_TOOLS, IntelligenceEvidence, IntelligenceReport
from intriqo_agents.threat_intel.sources import SourceRegistry
from intriqo_agents.threat_intel.tools import IntelligenceTools

BASE_TOOLS = frozenset(
    {"get_correlation_context", "get_task", "get_event", "get_incident", "list_findings", "submit_finding", "renew_task_lease"}
)


if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession


class ThreatIntelligenceAgent(RegisteredAgent):
    def __init__(
        self, sources: SourceRegistry | None = None, now: Callable[[], datetime] | None = None
    ) -> None:
        self.sources = sources or SourceRegistry()
        self.now = now or (lambda: datetime.now(timezone.utc))
        self._identity = AgentIdentity(
            "threat_intelligence_agent",
            AgentType.THREAT_INTEL,
            "1.0.0",
            Capability((AgentType.THREAT_INTEL,), BASE_TOOLS | TI_TOOLS),
        )

    @property
    def identity(self) -> AgentIdentity:
        return self._identity

    def run(self, context: ExecutionContext, session: ScopedSession) -> AgentResult:
        session.checkpoint()
        collected = self.now().isoformat()
        event = session.get_event(context.task.event_ids[0])
        incident = session.get_incident(context.task.incident_id)
        records = [
            normalize_persisted_event(event, collection_timestamp=collected),
            normalize_persisted_incident(incident, collection_timestamp=collected),
        ]
        collection_gaps = []
        upstream_records = []
        if context.task.workflow_id:
            upstream = session.get_correlation_context()
            upstream_records = upstream["items"]
            collection_gaps.extend(upstream["gaps"])
            for record in upstream_records:
                attrs = record.attributes
                collection_gaps.extend(attrs["gaps"])
                collection_gaps.extend("UPSTREAM_CONTRADICTION: " + c for c in attrs["contradictions"])
                if attrs["status"] != "SUCCESS":
                    collection_gaps.append("UPSTREAM_INVESTIGATION_INCONCLUSIVE")
        linked = incident.get("linked_event_ids", [])
        if isinstance(linked, list):
            related = sorted(set(linked) - {context.task.event_ids[0]})
            if len(related) > 4:
                collection_gaps.append(
                    "HISTORY_BUDGET_EXCEEDED: at most four linked events inspected"
                )
            for event_id in related[:4]:
                try:
                    records.append(
                        normalize_persisted_event(
                            session.get_event(event_id), collection_timestamp=collected
                        )
                    )
                except (ControlPlaneError, ValueError):
                    collection_gaps.append("RELATED_EVENT_UNAVAILABLE:" + event_id)
        tools = IntelligenceTools(session, self.sources, self.now)
        raw = [r.to_dict() for r in records]
        extraction = tools.call("ti_extract", records=raw)
        indicators = tools.call(
            "ti_deduplicate", indicators=[i.model_dump(mode="json") for i in extraction.indicators]
        ).indicators
        mappings = tools.call("ti_attack", records=raw).mappings
        gaps = collection_gaps + list(extraction.gaps)
        assessments = []
        intel_refs = []
        if not indicators:
            gaps.append("NO_SUPPORTED_STRUCTURED_INDICATORS")
        if not self.sources.sources:
            gaps.append("NO_INTELLIGENCE_SOURCES_CONFIGURED")

        def add(payload: IntelligenceEvidence) -> str:
            attrs = payload.model_dump(mode="json")
            record = EvidenceRecord(
                "ev:v1:tool:threat-intel:" + canonical_json_hash(attrs),
                "TOOL_RESULT",
                "DETERMINISTIC_TOOL",
                attrs,
                observed_at=payload.observation.observed_at if payload.observation else None,
                collection_timestamp=payload.retrieved_at,
            )
            session.register_intelligence_evidence(record)
            records.append(record)
            intel_refs.append(record.evidence_ref)
            return record.evidence_ref

        for indicator in indicators:
            session.checkpoint()
            pairs = []
            refs = list(indicator.evidence_refs)
            # Scoped history is available without an unrestricted historical database query.
            tools.call("ti_history", indicator=indicator.model_dump(mode="json"), records=raw)
            for source_id, source in self.sources.sources.items():
                # Bound evidence fan-out to 48 observations plus at most 12 assessments.
                if len(intel_refs) >= 48:
                    gaps.append("INTELLIGENCE_EVIDENCE_BUDGET_EXCEEDED")
                    break
                enrichment = tools.call(
                    "ti_local_lookup" if source.info.source_type == "LOCAL" else "ti_enrich",
                    indicator=indicator.model_dump(mode="json"),
                    source_id=source_id,
                )
                if enrichment.status != "OK":
                    gaps.append(f"{source_id}:{enrichment.status}")
                    continue
                for observation in enrichment.observations:
                    if len(intel_refs) >= 48:
                        gaps.append("INTELLIGENCE_EVIDENCE_BUDGET_EXCEEDED")
                        break
                    quality = tools.call(
                        "ti_reliability",
                        observation=observation.model_dump(mode="json"),
                        source=source.info.model_dump(mode="json"),
                    ).quality
                    pairs.append((observation, quality))
                    refs.append(
                        add(
                            IntelligenceEvidence(
                                task_id=context.task.task_id,
                                incident_id=context.task.incident_id,
                                category="SOURCE_OBSERVATION",
                                indicator=indicator,
                                parent_refs=indicator.evidence_refs,
                                observation=observation,
                                quality=quality,
                                source=source.info,
                                retrieved_at=enrichment.retrieved_at,
                            )
                        )
                    )
            assessment = assess(indicator, pairs, refs)
            assessments.append(assessment)
            add(
                IntelligenceEvidence(
                    task_id=context.task.task_id,
                    incident_id=context.task.incident_id,
                    category="DERIVED_ASSESSMENT",
                    indicator=indicator,
                    parent_refs=indicator.evidence_refs,
                    assessment=assessment,
                    mappings=[
                        m for m in mappings if set(m.evidence_refs) & set(indicator.evidence_refs)
                    ],
                    retrieved_at=collected,
                )
            )
        records.extend(upstream_records)
        # Generic model output remains separate from the deterministic classification.
        report = IntelligenceReport(
            indicator_count=len(indicators),
            intelligence_refs=intel_refs,
            assessments=assessments,
            gaps=sorted(set(gaps))[:64],
            reasoning_mode="REQUESTED_SHARED_ENGINE"
            if session.reasoning
            else "NOT_PERFORMED_DISABLED",
        )
        grounding_refs = tuple(r.evidence_ref for r in records)
        limitations = sorted(set(gaps + [g for a in assessments for g in a.gaps]))
        conflicts = tuple(
            Contradiction(
                f"ti-conflict-{n}",
                "SOURCE_CONFLICT",
                a.contradictions[0],
                tuple(a.evidence_refs),
                "Source reports disagree; neither overrides current evidence.",
                "MEDIUM",
                "OPEN",
            )
            for n, a in enumerate(assessments)
            if a.contradictions
        )
        grounding = GroundingAssessment(
            grounding_refs,
            contradictions=conflicts,
            gaps=tuple(
                EvidenceGap(f"ti-gap-{n}", "INSUFFICIENT_EVIDENCE", g)
                for n, g in enumerate(limitations[:64])
            ),
            deduplicated_evidence_count=len(grounding_refs),
        )
        return AgentResult(
            context.task.task_id,
            self.identity.agent_id,
            "INCONCLUSIVE",
            tuple(f"{a.indicator_id}: {a.classification}. {a.rationale}" for a in assessments)
            or ("No supported indicators; intelligence insufficient.",),
            tuple(r.to_dict() for r in records),
            0.0,
            metadata={
                "threat_intelligence": report.model_dump(mode="json"),
                "grounding": grounding.to_dict(),
            },
            summary="Deterministic intelligence review; current malicious behavior is not established.",
        )
