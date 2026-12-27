"""Pure deterministic resolver. No DB, transport, LLM, wall clock or execution calls."""

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from intriqo.policy.contracts import Evaluation, Policy, RuleResult
from intriqo.schemas.evidence import canonical, validate_schema
from intriqo.schemas.response_rules import SANDBOX_ACTION

ACTION_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "schemas/action_request_v2.json").read_text()
)
# Capabilities are code-owned, not declared by an agent or a policy document.
EXECUTION_CAPABILITIES = frozenset({SANDBOX_ACTION})
KNOWN_ACTIONS = frozenset(ACTION_SCHEMA["properties"]["action_type"]["enum"])


def instant(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Aware time required")
    return value.astimezone(timezone.utc)


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def policy_hash(policy):
    value = policy.model_dump(mode="json")
    value["rules"] = sorted(value["rules"], key=lambda r: r["rule_id"])
    for r in value["rules"]:
        r["actions"] = sorted(r["actions"])
        r["required_evidence_kinds"] = sorted(set(r["required_evidence_kinds"]))
    value["blocked_targets"] = sorted(set(value["blocked_targets"]))
    return digest(value)


@dataclass(frozen=True)
class Facts:
    identity_valid: bool = False
    source_valid: bool = False
    target_valid: bool = False
    incident_open: bool = False
    evidence_valid: bool = False
    evidence_time: str | None = None
    evidence_count: int = 0
    evidence_kinds: frozenset[str] = field(default_factory=frozenset)
    corroborated: bool = False
    contradictions: bool = True
    critical_asset: bool | None = None
    operational_context_known: bool = False
    policy_active: bool = False
    approval_valid: bool = False
    approval_rejected: bool = False
    capabilities: frozenset[str] = field(default_factory=frozenset)
    validation_failures: tuple[str, ...] = ()


def validate_action(action, now):
    canonical(action)
    validate_schema(action, ACTION_SCHEMA, ACTION_SCHEMA)
    created, expiry = instant(action["created_at"]), instant(action["expires_at"])
    if created > now or not 0 < (expiry - created).total_seconds() <= 3600 or expiry <= now:
        raise ValueError("Expired or invalid proposal time")
    if len(set(action["evidence_refs"])) != len(action["evidence_refs"]):
        raise ValueError("Duplicate evidence")
    if not set(action["target"]["evidence_refs"]) <= set(action["evidence_refs"]):
        raise ValueError("Target references not supported by proposal")


def evaluate(action, policy, facts, evaluated_at):
    """Explicit trusted facts are constructed only by the server service.
    Injected facts enable isolated tests; HTTP clients cannot submit them.
    """
    try:
        now = instant(evaluated_at)
        validate_action(action, now)
        if not isinstance(policy, Policy) or not isinstance(facts, Facts):
            raise ValueError("Invalid dependencies")
        reasons = set(facts.validation_failures)
        checks = {
            "IDENTITY_INVALID": facts.identity_valid,
            "SOURCE_INVALID": facts.source_valid,
            "TARGET_INVALID": facts.target_valid,
            "INCIDENT_NOT_OPEN": facts.incident_open,
            "EVIDENCE_INVALID": facts.evidence_valid,
            "POLICY_INACTIVE": facts.policy_active,
        }
        reasons.update(k for k, v in checks.items() if v is not True)
        if not instant(policy.valid_from) <= now < instant(policy.valid_until):
            reasons.add("POLICY_EXPIRED")
        kind = action["action_type"]
        if kind not in facts.capabilities:
            reasons.add("CAPABILITY_UNSUPPORTED")
        if action["target"]["identifier"] in policy.blocked_targets:
            reasons.add("TARGET_RESTRICTED")
        if action["recommendation_status"] == "NOT_RECOMMENDED":
            reasons.add("ACTION_NOT_RECOMMENDED")
        if facts.approval_rejected:
            reasons.add("HUMAN_REJECTED")
        applicable = sorted([r for r in policy.rules if kind in r.actions], key=lambda r: r.rule_id)
        if not applicable:
            reasons.add("NO_APPLICABLE_RULE")
        effects = {r.effect for r in applicable}
        if "DENY" in effects:
            reasons.add("EXPLICIT_DENY")
        if "DENY" in effects and len(effects) > 1:
            reasons.add("POLICY_CONFLICT")
        rule_results = []
        ranks = {"LOW": 0, "MODERATE": 1, "HIGH": 2, "UNKNOWN": 3}
        for rule in applicable:
            issues = []
            if facts.evidence_count < rule.min_evidence_refs:
                issues.append("EVIDENCE_INSUFFICIENT")
            if not set(rule.required_evidence_kinds) <= facts.evidence_kinds:
                issues.append("EVIDENCE_CATEGORY_MISSING")
            if rule.effect == "DENY":
                issues.append("EXPLICIT_DENY")
            if ranks[action["operational_risk"]] > ranks[rule.max_operational_risk]:
                issues.append("OPERATIONAL_RISK_LIMIT")
            if ranks[action["security_risk"]] > ranks[rule.max_security_risk]:
                issues.append("SECURITY_RISK_LIMIT")
            if rule.require_reversible and action["reversibility"] != "REVERSIBLE":
                issues.append("ROLLBACK_INSUFFICIENT")
            if rule.require_corroboration and (not facts.corroborated or facts.contradictions):
                issues.append("CORROBORATION_REQUIRED")
            try:
                age = (now - instant(facts.evidence_time)).total_seconds()
                if not 0 <= age <= rule.max_evidence_age_seconds:
                    issues.append("EVIDENCE_STALE")
            except (ValueError, TypeError):
                issues.append("EVIDENCE_TIME_UNKNOWN")
            if kind not in {"REVIEW_INCIDENT", "NOTIFY_ANALYST", SANDBOX_ACTION} and (
                not facts.operational_context_known or facts.critical_asset is not False
            ):
                issues.append("ASSET_CONTEXT_RESTRICTED")
            reasons.update(issues)
            rule_results.append(
                RuleResult(
                    rule_id=rule.rule_id,
                    effect=rule.effect,
                    passed=not issues,
                    reasons=sorted(set(issues)),
                )
            )
        required = (
            action["human_approval_required"]
            or "HUMAN_APPROVAL" in effects
            or action["operational_risk"] in {"MODERATE", "HIGH", "UNKNOWN"}
        )
        role = "ADMIN" if any(r.reviewer_role == "ADMIN" for r in applicable) else "ANALYST"
        outcome = (
            "DENY"
            if reasons
            else "HUMAN_APPROVAL"
            if required and not facts.approval_valid
            else "ALLOW"
        )
        return Evaluation(
            decision=outcome,
            reasons=sorted(reasons),
            rule_results=rule_results,
            approval_required=required,
            reviewer_role=role,
        )
    except Exception:
        # Never convert validation, configuration or resolver failures to authorization.
        return Evaluation(
            decision="DENY",
            reasons=["EVALUATION_INVALID"],
            rule_results=[],
            approval_required=True,
            reviewer_role="ADMIN",
        )
