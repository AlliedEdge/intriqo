"""Deterministic authorization invariants over an explicit trusted test context."""

import itertools
import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from intriqo.policy.contracts import DecisionRecord, Policy, Rule
from intriqo.policy.engine import Facts, evaluate, policy_hash
from intriqo.schemas.response_rules import build_report

NOW = datetime(2026, 12, 4, 12, tzinfo=timezone.utc)


def action():
    incident = {"incident_id": "incident-1", "status": "OPEN", "severity": "LOW"}
    event = {
        "evidence_ref": "ev:v1:cp:event:event-1",
        "attributes": {
            "event_id": "event-1",
            "event_type": "UNKNOWN",
            "timestamp": NOW.isoformat(),
            "source_address": "8.8.8.8",
            "destination_address": "10.0.0.1",
        },
    }
    return build_report("task-1", incident, [event], [], NOW.isoformat(), "NOT_PERFORMED_DISABLED")[
        "actions"
    ][0]


def policy(rules=None):
    return Policy(
        version="test-1",
        valid_from=(NOW - timedelta(days=1)).isoformat(),
        valid_until=(NOW + timedelta(days=1)).isoformat(),
        rules=rules
        or [
            Rule(
                rule_id="review",
                actions=["REVIEW_INCIDENT"],
                effect="ALLOW",
                require_reversible=False,
                require_corroboration=False,
                max_security_risk="HIGH",
            )
        ],
    )


def facts():
    return Facts(
        identity_valid=True,
        source_valid=True,
        target_valid=True,
        incident_open=True,
        evidence_valid=True,
        evidence_time=NOW.isoformat(),
        evidence_count=2,
        evidence_kinds=frozenset({"EVENT", "INCIDENT"}),
        corroborated=True,
        contradictions=False,
        critical_asset=False,
        operational_context_known=True,
        policy_active=True,
        capabilities=frozenset({"REVIEW_INCIDENT"}),
    )


def supported_action():
    # Runtime has no execution capabilities. UNKNOWN security risk cannot be relaxed.
    a = action()
    a["security_risk"] = "LOW"
    return a


def test_current_proposals_are_denied_even_after_review():
    result = evaluate(
        action(), policy(), replace(facts(), capabilities=frozenset(), approval_valid=True), NOW
    )
    assert (
        result.decision == "DENY"
        and "CAPABILITY_UNSUPPORTED" in result.reasons
        and "SECURITY_RISK_LIMIT" in result.reasons
    )


def test_approval_mandatory_and_never_execution():
    a = supported_action()
    assert evaluate(a, policy(), facts(), NOW).decision == "HUMAN_APPROVAL"
    result = evaluate(a, policy(), replace(facts(), approval_valid=True), NOW)
    assert result.decision == "ALLOW" and result.execution_permitted is False


@pytest.mark.parametrize(
    "field",
    [
        "identity_valid",
        "source_valid",
        "target_valid",
        "incident_open",
        "evidence_valid",
        "policy_active",
    ],
)
def test_invalid_fact_never_allows(field):
    assert (
        evaluate(
            supported_action(),
            policy(),
            replace(facts(), approval_valid=True, **{field: False}),
            NOW,
        ).decision
        == "DENY"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("action_type", "EXEC_SHELL"),
        ("policy_authorization", "ALLOW"),
        ("expires_at", "2000-01-01T00:00:00Z"),
        ("created_at", "2026-12-04T12:01:00Z"),
        ("target", {"entity": "HOST", "identifier": "foreign", "evidence_refs": []}),
        ("command", "echo unsafe"),
        ("human_approval_required", False),
        ("schema_version", "unknown"),
    ],
)
def test_invalid_request_never_allows(field, value):
    a = supported_action()
    a[field] = value
    assert evaluate(a, policy(), replace(facts(), approval_valid=True), NOW).decision == "DENY"


def test_rule_permutations_deny_and_determinism():
    rules = [
        Rule(
            rule_id="a",
            actions=["REVIEW_INCIDENT"],
            effect="ALLOW",
            require_reversible=False,
            require_corroboration=False,
        ),
        Rule(rule_id="b", actions=["REVIEW_INCIDENT"], effect="DENY"),
        Rule(rule_id="c", actions=["REVIEW_INCIDENT"], effect="HUMAN_APPROVAL"),
    ]
    outputs = []
    hashes = []
    for ordering in itertools.permutations(rules):
        p = policy(list(ordering))
        hashes.append(policy_hash(p))
        result = evaluate(supported_action(), p, replace(facts(), approval_valid=True), NOW)
        assert result.decision == "DENY" and "POLICY_CONFLICT" in result.reasons
        outputs.append(result.model_dump())
    assert all(r == outputs[0] for r in outputs) and len(set(hashes)) == 1


def test_boolean_fact_combinations_never_bypass_invalid_identity_or_evidence():
    for identity, evidence, approval in itertools.product([False, True], repeat=3):
        result = evaluate(
            supported_action(),
            policy(),
            replace(
                facts(), identity_valid=identity, evidence_valid=evidence, approval_valid=approval
            ),
            NOW,
        )
        if not identity or not evidence:
            assert result.decision == "DENY"
        elif not approval:
            assert result.decision == "HUMAN_APPROVAL"
        else:
            assert result.decision == "ALLOW"


@pytest.mark.parametrize("seconds", [-1, 0, 3600, 86400])
def test_expiration_boundaries(seconds):
    a = supported_action()
    now = NOW + timedelta(seconds=seconds)
    result = evaluate(a, policy(), replace(facts(), approval_valid=True), now)
    assert (
        result.decision != "ALLOW" if seconds < 0 or seconds >= 3600 else result.decision == "ALLOW"
    )


def test_fail_closed_unknown_policy_exception_and_bad_config():
    assert evaluate(supported_action(), None, facts(), NOW).decision == "DENY"
    assert evaluate(None, policy(), facts(), NOW).decision == "DENY"
    with pytest.raises(ValueError):
        Policy.model_validate({**policy().model_dump(), "python": "os.system"})
    with pytest.raises(ValueError):
        policy([Rule(rule_id="a", actions=["REVIEW_INCIDENT"], effect="ALLOW")] * 2)


def test_evidence_freshness_contradictions_risk_and_target_restrictions():
    rule = Rule(rule_id="strict", actions=["REVIEW_INCIDENT"], effect="ALLOW")
    p = policy([rule])
    a = supported_action()
    a["reversibility"] = "REVERSIBLE"
    for changes, reason in [
        ({"evidence_time": None}, "EVIDENCE_TIME_UNKNOWN"),
        ({"evidence_time": (NOW - timedelta(days=1)).isoformat()}, "EVIDENCE_STALE"),
        ({"contradictions": True}, "CORROBORATION_REQUIRED"),
        ({"corroborated": False}, "CORROBORATION_REQUIRED"),
        ({"approval_rejected": True}, "HUMAN_REJECTED"),
    ]:
        r = evaluate(a, p, replace(facts(), approval_valid=True, **changes), NOW)
        assert r.decision == "DENY" and reason in r.reasons
    p = Policy.model_validate({**p.model_dump(), "blocked_targets": ["incident-1"]})
    assert "TARGET_RESTRICTED" in evaluate(a, p, facts(), NOW).reasons


def test_legacy_placeholder_no_longer_allows():
    from intriqo.policy.policy_engine import ActionRequest, PolicyEngine

    for kind in ("NOTIFY_ANALYST", "CREATE_TICKET", "BLOCK_IP"):
        assert PolicyEngine().evaluate(ActionRequest(kind, "anything")).decision == "DENY"


def test_schema_exports_and_policy_hash_changes():
    root = Path(__file__).resolve().parents[3]
    for model, name in ((Policy, "security_policy_v1"), (DecisionRecord, "policy_decision_v2")):
        assert (
            json.loads((root / "contracts/actions" / f"{name}.json").read_text())
            == model.model_json_schema()
        )
    p = policy()
    p2 = Policy.model_validate({**p.model_dump(), "version": "test-2"})
    assert policy_hash(p) != policy_hash(p2)


def test_evidence_count_and_category_requirements():
    rule = Rule(
        rule_id="categories",
        actions=["REVIEW_INCIDENT"],
        effect="ALLOW",
        min_evidence_refs=3,
        required_evidence_kinds=["TOOL_RESULT"],
    )
    result = evaluate(
        supported_action(), policy([rule]), replace(facts(), approval_valid=True), NOW
    )
    assert result.decision == "DENY"
    assert {"EVIDENCE_INSUFFICIENT", "EVIDENCE_CATEGORY_MISSING"} <= set(result.reasons)
