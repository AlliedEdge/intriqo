from dataclasses import replace

import pytest

from intriqo_agents.investigation.evidence import (
    EvidenceIntegrityError,
    deduplicate_evidence,
    normalize_persisted_event,
)
from intriqo_agents.state.evidence import EvidenceRecord


def test_identical_records_retain_duplicate_provenance():
    first = normalize_persisted_event({"event_id": "evt-a", "value": 1},
                                     collection_timestamp="2026-12-03T00:00:00Z")
    second = replace(first, collection_timestamp="2026-12-03T00:01:00Z")
    result = deduplicate_evidence([first, second])
    assert result.evidence == (first,)
    assert result.duplicate_count == 1
    assert result.duplicate_records == (second,)


def test_different_identity_equal_hash_retains_both_sources():
    first = EvidenceRecord("ev:v1:test:fixture:a", "OBSERVATION", "TEST_FIXTURE", {"v": 1})
    second = replace(first, evidence_ref="ev:v1:test:fixture:b")
    assert first.content_hash == second.content_hash
    assert deduplicate_evidence([first, second]).evidence == (first, second)


def test_conflicting_hashes_never_disappear(caplog):
    first = normalize_persisted_event({"event_id": "evt-a", "value": 1})
    second = normalize_persisted_event({"event_id": "evt-a", "value": 2})
    with pytest.raises(EvidenceIntegrityError) as raised:
        deduplicate_evidence([first, second])
    assert raised.value.records == (first, second)
    assert "evidence_identity_conflict" in caplog.text


def test_modified_content_cannot_reuse_digest():
    first = normalize_persisted_event({"event_id": "evt-a", "value": 1}).to_dict()
    first["attributes"]["value"] = 2
    with pytest.raises(ValueError, match="content_hash"):
        EvidenceRecord.from_dict(first)
