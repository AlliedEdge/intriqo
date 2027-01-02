"""Incident-scoped analytical specialist, with existing lifecycle and optional reasoning."""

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
from intriqo_agents.correlation.analysis import candidates, classification, delta, event_summary
from intriqo_agents.correlation.contracts import (
    COR_TOOLS,
    AnalysisInput,
    Event,
    Finding,
    Graph,
    Node,
    Policy,
)
from intriqo_agents.correlation.tools import CorrelationTools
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
    canonical_json,
    canonical_json_hash,
)
from intriqo_agents.state.result import AgentResult

BASE_TOOLS = frozenset(
    {
        "get_task",
        "get_event",
        "get_incident",
        "list_findings",
        "submit_finding",
        "renew_task_lease",
        "get_correlation_context",
    }
)


if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession


class CorrelationAgent(RegisteredAgent):
    def __init__(self, policy: Policy | None = None) -> None:
        self.policy = policy or Policy()
        self._identity = AgentIdentity(
            "correlation_agent",
            AgentType.CORRELATION,
            "1.0.0",
            Capability((AgentType.CORRELATION,), BASE_TOOLS | COR_TOOLS),
        )

    @property
    def identity(self) -> AgentIdentity:
        return self._identity

    def run(self, context: ExecutionContext, session: ScopedSession) -> AgentResult:
        collected = datetime.now(timezone.utc).isoformat()
        incident = session.get_incident(context.task.incident_id)
        incident_record = normalize_persisted_incident(incident, collection_timestamp=collected)
        records = [incident_record]
        events: list[Event] = []
        gaps = []
        ids = [context.task.event_ids[0]] + sorted(
            set(incident.get("linked_event_ids", [])) - {context.task.event_ids[0]}
        )
        if len(ids) > self.policy.max_events:
            gaps.append("EVENT_LIMIT: bounded incident snapshot; omitted events are unknown")
        total_bytes = len(canonical_json(incident_record.to_dict()).encode())
        for event_id in ids[: self.policy.max_events]:
            session.checkpoint()
            try:
                raw = session.get_event(event_id)
                if raw.get("event_id") != event_id:
                    raise ValueError("Event identity mismatch")
                try:
                    record = normalize_persisted_event(raw, collection_timestamp=collected)
                except ValueError:
                    from intriqo_agents.contracts.execution import timestamp

                    try:
                        timestamp(raw.get("timestamp"))
                    except (ValueError, TypeError, AttributeError):
                        record = EvidenceRecord(
                            "ev:v1:cp:event:" + event_id,
                            "EVENT",
                            "CONTROL_PLANE",
                            raw,
                            observed_at=None,
                            collection_timestamp=collected,
                        )
                    else:
                        raise
                event, issues = event_summary(record)
                gaps.extend(issues)
                distance = delta(events[0], event) if events else None
                if distance is not None and distance > self.policy.window_seconds:
                    gaps.append("OUTSIDE_ANALYSIS_WINDOW:" + record.evidence_ref)
                    continue
                size = len(canonical_json(record.to_dict()).encode())
                if total_bytes + size > 48000:
                    gaps.append("EVENT_BYTE_LIMIT:" + record.evidence_ref)
                    continue
                total_bytes += size
                events.append(event)
                records.append(record)
            except (ControlPlaneError, ValueError):
                gaps.append("EVENT_UNAVAILABLE:" + event_id)
        projections = []
        try:
            upstream = session.get_correlation_context()
            gaps.extend(upstream["gaps"])
            if len(upstream["items"]) > self.policy.max_findings:
                gaps.append("FINDING_LIMIT")
            for record in upstream["items"][: self.policy.max_findings]:
                attrs = record.to_dict()["attributes"]
                if "ev:v1:cp:event:" + attrs["event_id"] not in {e.event_ref for e in events}:
                    gaps.append("FINDING_EVENT_NOT_ANALYZED:" + attrs["finding_id"])
                    continue
                projections.append(Finding(evidence_ref=record.evidence_ref, **attrs))
                records.append(record)
        except ControlPlaneError:
            gaps.append("FINDING_CONTEXT_UNAVAILABLE")
        data = AnalysisInput(
            events=events,
            findings=projections,
            incident_ref=incident_record.evidence_ref,
            policy=self.policy,
        )
        encoded = data.model_dump(mode="json")
        tools = CorrelationTools(session)
        tools.call("cor_refs", encoded)
        timeline = tools.call("cor_timeline", encoded).timeline
        entities = tools.call("cor_entities", encoded).nodes
        if len({v.entity_id for e in events for v in e.entities}) > len(entities):
            gaps.append("ENTITY_NODE_LIMIT")
        shared = tools.call("cor_indicators", encoded)
        finding_edges = tools.call("cor_findings", encoded)
        behaviors = tools.call("cor_behaviors", encoded)
        hypotheses = tools.call("cor_relationships", encoded)
        temporal = tools.call("cor_windows", encoded)
        relationships = (
            shared.relationships
            + finding_edges.relationships
            + behaviors.relationships
            + hypotheses.relationships
            + temporal.relationships
        )
        if len(candidates(data)[0]) > self.policy.max_relationships:
            gaps.append("RELATIONSHIP_LIMIT")
        hypothesis_capacity = max(
            0, 64 - (1 + len(events) + len(entities) + len(projections) + len(finding_edges.nodes))
        )
        admitted_hypotheses = {n.node_id for n in hypotheses.nodes[:hypothesis_capacity]}
        if len(hypotheses.nodes) > hypothesis_capacity:
            gaps.append("HYPOTHESIS_NODE_LIMIT")
        relationships = [
            r
            for r in relationships
            if r.relationship_type != "SUPPORTS_HYPOTHESIS" or r.target in admitted_hypotheses
        ]
        relationships = relationships[: self.policy.max_relationships]
        rel_data = {**encoded, "relationships": [r.model_dump(mode="json") for r in relationships]}
        relationships = tools.call("cor_deduplicate", rel_data).relationships
        tools.call(
            "cor_consistency",
            {**encoded, "relationships": [r.model_dump(mode="json") for r in relationships]},
        )
        used_hypotheses = {
            r.target for r in relationships if r.relationship_type == "SUPPORTS_HYPOTHESIS"
        }
        nodes = [
            Node(
                node_id=incident_record.evidence_ref,
                kind="INCIDENT",
                label="Existing Control Plane incident grouping",
                evidence_refs=[incident_record.evidence_ref],
            )
        ]
        nodes += [
            Node(node_id=e.event_ref, kind="EVENT", label=e.event_type, evidence_refs=[e.event_ref])
            for e in events
        ]
        nodes += entities
        nodes += finding_edges.nodes[
            : max(0, 64 - (1 + len(events) + len(entities) + len(projections)))
        ]
        if sum(len(f.intelligence) for f in projections) > 8:
            gaps.append("INTELLIGENCE_NODE_LIMIT")
        nodes += [
            Node(
                node_id=f.evidence_ref,
                kind="FINDING",
                label=f.agent_name,
                evidence_refs=[f.evidence_ref],
            )
            for f in projections
        ]
        nodes += [n for n in hypotheses.nodes if n.node_id in used_hypotheses]
        if len(nodes) > 64:
            raise ValueError("Graph node bound")
        conflicts = sorted(set(c for f in projections for c in f.contradictions))
        gaps.extend(g for f in projections for g in f.gaps)
        gaps.append("No causality, malicious intent or complete attack chain is established.")
        if any(e.event_type == "ML_ANOMALY" for e in events):
            gaps.append("ML predictions are experimental observations, not attack ground truth.")
        if len(events) < 2:
            gaps.append("Fewer than two usable events.")
        if len(conflicts) > 32:
            gaps.append("CONTRADICTION_LIMIT")
        refs = [r.evidence_ref for r in records]
        graph = Graph(
            task_id=context.task.task_id,
            incident_id=context.task.incident_id,
            policy=self.policy,
            nodes=nodes,
            relationships=relationships,
            timeline=timeline,
            patterns=behaviors.patterns,
            classification=classification(relationships, len(events)),
            contradictions=conflicts[:32],
            gaps=sorted(set(gaps))[:64],
            evidence_refs=refs,
            reasoning_mode="REQUESTED_SHARED_ENGINE"
            if session.reasoning
            else "NOT_PERFORMED_DISABLED",
        )
        attrs = graph.model_dump(mode="json")
        # Keep the entire graph within the existing canonical evidence envelope.
        canonical_json(attrs)
        graph_record = EvidenceRecord(
            "ev:v1:tool:correlation:" + canonical_json_hash(attrs),
            "TOOL_RESULT",
            "DETERMINISTIC_TOOL",
            attrs,
            collection_timestamp=collected,
        )
        session.register_correlation_graph(graph_record)
        records.append(graph_record)
        grounding_refs = tuple(r.evidence_ref for r in records)
        grounding = GroundingAssessment(
            grounding_refs,
            gaps=tuple(
                EvidenceGap("cor-gap-" + str(i), "INSUFFICIENT_EVIDENCE", g)
                for i, g in enumerate(graph.gaps)
            ),
            contradictions=tuple(
                Contradiction(
                    "cor-conflict-" + str(i),
                    "SOURCE_CONFLICT",
                    c,
                    (
                        graph_record.evidence_ref,
                        next(f.evidence_ref for f in projections if c in f.contradictions),
                    ),
                    "Upstream disagreement is preserved; correlation does not resolve it.",
                    "MEDIUM",
                    "OPEN",
                )
                for i, c in enumerate(graph.contradictions)
            ),
            deduplicated_evidence_count=len(grounding_refs),
        )
        return AgentResult(
            context.task.task_id,
            self.identity.agent_id,
            "INCONCLUSIVE",
            (
                f"{len(events)} events; {len(relationships)} bounded relationships; {graph.classification}. No causal or complete attack claim.",
            ),
            tuple(r.to_dict() for r in records),
            0.0,
            metadata={
                "grounding": grounding.to_dict(),
                "correlation": {
                    "schema_version": "correlation_report.v1",
                    "graph_ref": graph_record.evidence_ref,
                    "classification": graph.classification,
                    "event_count": len(events),
                    "relationship_count": len(relationships),
                    "reasoning_mode": graph.reasoning_mode,
                    "confidence_interpretation": "UNASSESSED_NOT_PROBABILITY",
                },
            },
            summary="Evidence-backed incident correlation; hypotheses remain unverified.",
        )
