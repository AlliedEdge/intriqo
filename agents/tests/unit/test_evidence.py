"""Focused tests for Evidence-Grounded Investigation v1 foundations."""

from __future__ import annotations

import json
import math
import unittest
from dataclasses import FrozenInstanceError

from intriqo_agents.investigation.evidence import (
    build_grounding_assessment,
    deduplicate_evidence,
    detect_contradictions,
    normalize_persisted_event,
    normalize_persisted_incident,
    normalize_related_event,
    normalize_tool_evidence,
)
from intriqo_agents.state.evidence import (
    SCHEMA_VERSION,
    CanonicalizationError,
    Contradiction,
    EvidenceGap,
    EvidenceRecord,
    GroundedConclusion,
    GroundingAssessment,
    canonical_json,
    event_evidence_ref,
    incident_evidence_ref,
    stable_content_hash,
    tool_evidence_ref,
    validate_evidence_ref,
)


class TestCanonicalEvidence(unittest.TestCase):
    def test_canonical_json_is_sorted_and_compact(self) -> None:
        self.assertEqual(
            canonical_json({"z": [True, 2], "a": {"d": "x", "c": None}}),
            '{"a":{"c":null,"d":"x"},"z":[true,2]}',
        )

    def test_rejects_non_json_safe_and_unbounded_values(self) -> None:
        with self.assertRaises(TypeError):
            canonical_json({"unsupported": {1, 2}})
        with self.assertRaises(CanonicalizationError):
            canonical_json({"nan": math.nan})
        with self.assertRaises(CanonicalizationError):
            canonical_json({"too_large": "x" * 4097})
        with self.assertRaises(CanonicalizationError):
            canonical_json({"too_deep": [[[[[[[[[[[[[1]]]]]]]]]]]]]})
        with self.assertRaises(ValueError):
            EvidenceRecord.from_json(
                '{"evidence_ref":"ev:v1:cp:event:e1",'
                '"kind":"EVENT","kind":"EVENT",'
                '"source_environment":"CONTROL_PLANE"}'
            )

    def test_evidence_models_are_immutable_and_deeply_bounded(self) -> None:
        record = EvidenceRecord(
            evidence_ref=event_evidence_ref("evt-1"),
            kind="EVENT",
            source_environment="CONTROL_PLANE",
            attributes={"details": {"ports": [22, 443]}},
        )
        with self.assertRaises(FrozenInstanceError):
            record.kind = "INCIDENT"  # type: ignore[misc]
        with self.assertRaises(TypeError):
            record.attributes["new"] = "value"  # type: ignore[index]
        with self.assertRaises(TypeError):
            record.attributes["details"]["ports"].append(8080)  # type: ignore[index]
        self.assertEqual(record, EvidenceRecord.from_json(record.to_json()))


class TestEvidenceIdentityAndReferences(unittest.TestCase):
    def test_collection_timestamp_is_not_part_of_content_hash(self) -> None:
        base = {
            "evidence_ref": event_evidence_ref("evt-2"),
            "kind": "EVENT",
            "source_environment": "CONTROL_PLANE",
            "attributes": {"event_type": "PORT_SCAN", "severity": "HIGH"},
            "observed_at": "2026-10-20T10:00:00Z",
        }
        first = EvidenceRecord(**base, collection_timestamp="2026-10-20T10:01:00Z")
        second = EvidenceRecord(**base, collection_timestamp="2026-10-20T10:02:00Z")
        self.assertEqual(first.content_hash, second.content_hash)
        self.assertEqual(
            stable_content_hash({"value": "same", "collection_timestamp": "one"}),
            stable_content_hash({"value": "same", "collection_timestamp": "two"}),
        )

    def test_reference_forms_are_stable_and_validated(self) -> None:
        self.assertEqual(event_evidence_ref("evt-9"), "ev:v1:cp:event:evt-9")
        self.assertEqual(incident_evidence_ref("inc-9"), "ev:v1:cp:incident:inc-9")
        self.assertTrue(
            tool_evidence_ref("query_network_flows", {"target": "10.0.0.2"}).startswith(
                "ev:v1:tool:query_network_flows:"
            )
        )
        with self.assertRaises(ValueError):
            validate_evidence_ref("ev:v1:cp:event:not valid")
        with self.assertRaises(ValueError):
            validate_evidence_ref("ev:v1:tool:query_network_flows:not-a-sha")

    def test_tool_request_reference_is_order_independent(self) -> None:
        first = tool_evidence_ref("tool", {"b": 2, "a": 1})
        second = tool_evidence_ref("tool", {"a": 1, "b": 2})
        self.assertEqual(first, second)


class TestEvidenceNormalizationAndAssessment(unittest.TestCase):
    def setUp(self) -> None:
        self.event = normalize_persisted_event(
            {
                "event_id": "evt-100",
                "timestamp": "2026-10-20T10:00:00Z",
                "event_type": "PORT_SCAN",
                "severity": "HIGH",
                "source_address": "10.0.0.1",
                "destination_address": "10.0.0.2",
                "collection_timestamp": "2026-10-20T10:00:01Z",
            }
        )
        self.incident = normalize_persisted_incident(
            {
                "incident_id": "inc-100",
                "detected_at": "2026-10-20T10:00:00Z",
                "status": "OPEN",
            }
        )
        self.related = normalize_related_event(
            {
                "event_id": "evt-101",
                "timestamp": "2026-10-20T10:00:02Z",
                "event_type": "SYN_FLOOD",
                "severity": "CRITICAL",
            }
        )

    def test_normalizers_preserve_source_semantics_and_refs(self) -> None:
        self.assertEqual(self.event.source_environment, "CONTROL_PLANE")
        self.assertEqual(self.event.evidence_ref, "ev:v1:cp:event:evt-100")
        self.assertEqual(self.incident.kind, "INCIDENT")
        self.assertEqual(self.incident.evidence_ref, "ev:v1:cp:incident:inc-100")
        self.assertEqual(self.related.kind, "RELATED_EVENT")
        self.assertEqual(self.related.evidence_ref, "ev:v1:cp:event:evt-101")

    def test_duplicate_detection_reports_explicit_counts(self) -> None:
        duplicate = normalize_persisted_event(
            {
                "event_id": "evt-100",
                "timestamp": "2026-10-20T10:00:00Z",
                "event_type": "PORT_SCAN",
                "severity": "HIGH",
                "source_address": "10.0.0.1",
                "destination_address": "10.0.0.2",
                "collection_timestamp": "2026-10-20T10:02:00Z",
            }
        )
        result = deduplicate_evidence((self.event, duplicate, self.incident))
        self.assertEqual(result.input_count, 3)
        self.assertEqual(result.unique_count, 2)
        self.assertEqual(result.duplicate_count, 1)
        self.assertEqual(result.deduplicated_evidence_count, 2)

    def test_contradiction_detection_is_deterministic(self) -> None:
        left = normalize_persisted_event(
            {"event_id": "evt-a", "timestamp": "2026-10-20T10:00:00Z", "severity": "HIGH"}
        )
        right = normalize_persisted_event(
            {"event_id": "evt-b", "timestamp": "2026-10-20T10:00:00Z", "severity": "LOW"}
        )
        first = detect_contradictions((left, right))
        second = detect_contradictions((right, left))
        self.assertEqual(first, second)
        self.assertEqual(first[0].kind, "VALUE_CONFLICT")
        self.assertEqual(set(first[0].evidence_refs), {left.evidence_ref, right.evidence_ref})

    def test_assessment_contains_required_grounding_fields_and_round_trips(self) -> None:
        conclusion = GroundedConclusion(
            conclusion_id="conclusion-1",
            kind="THREAT",
            statement="The source performed a port scan.",
            evidence_refs=(self.event.evidence_ref,),
            rationale="The persisted detector event identifies PORT_SCAN.",
            confidence=0.95,
            severity="HIGH",
            status="SUPPORTED",
        )
        gap = EvidenceGap(
            gap_id="gap-1",
            kind="MISSING_RELATED_EVENT",
            description="No host activity receipt was available.",
        )
        assessment = build_grounding_assessment(
            (self.event, self.event, self.incident),
            conclusions=(conclusion,),
            gaps=(gap,),
            contradictions=(),
        )
        payload = assessment.to_dict()
        self.assertEqual(payload["schema_version"], SCHEMA_VERSION)
        for field in (
            "evidence_refs",
            "conclusions",
            "gaps",
            "contradictions",
            "deduplicated_evidence_count",
            "input_evidence_count",
            "duplicate_evidence_count",
        ):
            self.assertIn(field, payload)
        self.assertEqual(payload["deduplicated_evidence_count"], 2)
        self.assertEqual(payload["input_evidence_count"], 3)
        self.assertEqual(payload["duplicate_evidence_count"], 1)
        nested = {"finding_metadata": assessment.to_finding_metadata()}
        json.loads(json.dumps(nested))
        restored = GroundingAssessment.from_json(assessment.to_json())
        self.assertEqual(assessment, restored)

    def test_conclusion_and_contradiction_validation(self) -> None:
        with self.assertRaises(ValueError):
            GroundedConclusion(
                conclusion_id="c-1",
                kind="THREAT",
                statement="bad",
                evidence_refs=(self.event.evidence_ref,),
                rationale="bad",
                confidence=1.1,
                severity="HIGH",
                status="SUPPORTED",
            )
        with self.assertRaises(ValueError):
            GroundedConclusion(
                conclusion_id="c-1",
                kind="THREAT",
                statement="bad",
                evidence_refs=(self.event.evidence_ref,),
                rationale="bad",
                confidence=0.5,
                severity="HIGH",
                status="NOT_A_STATUS",
            )
        with self.assertRaises(ValueError):
            Contradiction(
                contradiction_id="x-1",
                kind="VALUE_CONFLICT",
                statement="one reference is not enough",
                evidence_refs=(self.event.evidence_ref,),
                rationale="bad",
                severity="HIGH",
                status="OPEN",
            )
        with self.assertRaises(ValueError):
            GroundingAssessment(
                evidence_refs=(self.event.evidence_ref,),
                deduplicated_evidence_count=0,
            )

    def test_malformed_persisted_values_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            normalize_persisted_event({"event_id": "evt-bad", "timestamp": "tomorrow"})
        with self.assertRaises(TypeError):
            normalize_persisted_event({"event_id": "evt-bad", "details": {"bad": {1, 2}}})
        with self.assertRaises(ValueError):
            EvidenceRecord(
                evidence_ref="ev:v1:cp:event:evt-1",
                kind="UNSUPPORTED",
                source_environment="CONTROL_PLANE",
            )

    def test_tool_evidence_uses_deterministic_source(self) -> None:
        record = normalize_tool_evidence(
            "query_network_flows",
            {"source_ip": "10.0.0.1", "limit": 10},
            {"count": 1, "flows": []},
        )
        self.assertEqual(record.kind, "TOOL_RESULT")
        self.assertEqual(record.source_environment, "DETERMINISTIC_TOOL")
        self.assertTrue(record.evidence_ref.startswith("ev:v1:tool:query_network_flows:"))


if __name__ == "__main__":
    unittest.main()
