"""Pure deterministic response rules, mirrored into the CP package with parity tests.
No I/O, model decisions, execution, or authorization. Version changes require review.
"""

import hashlib
import ipaddress
import json
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from typing import AbstractSet, Any

PREFIX = "ev:v1:tool:response-finding:"
REPORT_PREFIX = "ev:v1:tool:response:"
LEGACY_VERSION = "response_catalogue.v1"
VERSION = "response_catalogue.v2"
SANDBOX_ACTION = "EXPORT_INCIDENT_SUMMARY"


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode()
    ).hexdigest()


def time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("Aware time required")
    return parsed


# Supported means a structured recommendation can be produced, never execution.
_SPECS = (
    (
        "REVIEW_INCIDENT",
        "LOW",
        "PARTIAL",
        "Review evidence to resolve uncertainty.",
        "Analyst time; no infrastructure change.",
        "Close the review after recording rationale; retained evidence cannot be uncollected.",
    ),
    (
        "PRESERVE_EVIDENCE",
        "MODERATE",
        "PARTIAL",
        "Retain evidence needed for investigation.",
        "Storage, sensitive data retention and collection overhead.",
        "Return to the prior retention plan after legal and analyst review; do not delete required evidence.",
    ),
    (
        "INCREASE_MONITORING",
        "MODERATE",
        "REVERSIBLE",
        "Observe recurrence and corroborate suspicious activity.",
        "Logging overhead, privacy and alert volume.",
        "Restore the documented monitoring baseline and verify telemetry health.",
    ),
    (
        "NOTIFY_ANALYST",
        "LOW",
        "PARTIAL",
        "Request timely human review of severe or contradictory evidence.",
        "Analyst interruption; messages cannot reliably be recalled.",
        "Send a correction if needed and close the escalation after verification.",
    ),
    (
        "BLOCK_IP",
        "HIGH",
        "REVERSIBLE",
        "Potentially interrupt traffic if the source is independently confirmed malicious.",
        "Shared IP or NAT users may lose connectivity; critical service outages are possible.",
        "Record the exact prior rule and owner; remove only the approved temporary rule, then verify legitimate connectivity and malicious traffic monitoring.",
    ),
    (
        "RESTRICT_CONNECTION",
        "HIGH",
        "REVERSIBLE",
        "Potentially reduce a verified connection threat.",
        "Legitimate sessions and dependencies may be disrupted.",
        "Restore the exact prior rule and validate service connectivity.",
    ),
    (
        "TEMPORARY_NETWORK_RULE",
        "HIGH",
        "REVERSIBLE",
        "Potentially contain verified traffic for a bounded interval.",
        "Incorrect scope can cause a service outage.",
        "Restore the saved rule state and verify traffic and rule expiration.",
    ),
    (
        "RATE_LIMIT_SOURCE",
        "HIGH",
        "REVERSIBLE",
        "Potentially reduce a verified traffic flood.",
        "Shared users can be throttled; capacity effects are unknown.",
        "Restore the prior limit and verify service latency and traffic volume.",
    ),
    (
        "ISOLATE_HOST",
        "HIGH",
        "UNKNOWN",
        "Potentially contain a verified compromised endpoint.",
        "Host identity and endpoint integrations are unavailable; isolation may stop critical services.",
        "Requires endpoint inventory, baseline connectivity and an authorized recovery procedure.",
    ),
    (
        "INVESTIGATE_ENDPOINT",
        "MODERATE",
        "PARTIAL",
        "Gather endpoint corroboration.",
        "Endpoint inventory and collection integration are unavailable.",
        "Stop approved collection and review retained evidence handling.",
    ),
    (
        "REVIEW_CREDENTIALS",
        "MODERATE",
        "UNKNOWN",
        "Assess potentially affected credentials.",
        "No credential or identity inventory is available.",
        "Document prior account state; credential changes require a separate recovery procedure.",
    ),
    (
        "ESCALATE_SEVERITY",
        "LOW",
        "REVERSIBLE",
        "Request reassessment of incident priority.",
        "May interrupt analysts or trigger downstream manual processes.",
        "Restore prior priority after documented analyst review.",
    ),
    (
        "WATCHLIST_INDICATOR",
        "MODERATE",
        "REVERSIBLE",
        "Watch for validated indicator recurrence.",
        "No watchlist integration; shared infrastructure creates false positives.",
        "Remove the reviewed entry and verify detection baseline.",
    ),
    (
        "ADDITIONAL_LOGGING",
        "MODERATE",
        "REVERSIBLE",
        "Collect missing telemetry.",
        "No logging control integration; storage, privacy and load must be reviewed.",
        "Restore prior logging and retention settings and verify telemetry health.",
    ),
)


def catalogue(version: str = VERSION) -> list[dict[str, Any]]:
    if version not in {LEGACY_VERSION, VERSION}:
        raise ValueError("Unknown response catalogue")
    specs: tuple[tuple[str, str, str, str, str, str], ...] = _SPECS
    if version == VERSION:
        specs += ((
            SANDBOX_ACTION,
            "LOW",
            "PARTIAL",
            "Preserve a redacted summary of the current incident evidence.",
            "Creates one summary in the control-plane demonstration sandbox.",
            "The sandbox summary is retained with its execution receipt.",
        ),)
    return [
        dict(
            action_type=a,
            recommendation_support="SUPPORTED"
            if a
            in {
                "REVIEW_INCIDENT",
                "PRESERVE_EVIDENCE",
                "INCREASE_MONITORING",
                "NOTIFY_ANALYST",
                "BLOCK_IP",
                SANDBOX_ACTION,
            }
            else "UNSUPPORTED",
            execution_support="UNSUPPORTED",
            operational_risk=r,
            reversibility=v,
            benefit=b,
            impact=i,
            rollback=back,
        )
        for a, r, v, b, i, back in specs
    ]


def build_report(
    task_id: str,
    incident: dict[str, Any],
    event_records: Sequence[dict[str, Any]],
    projections: Sequence[dict[str, Any]],
    created_at: str,
    reasoning_mode: str,
    context_gaps: Iterable[str] = (),
    *,
    catalogue_version: str = VERSION,
) -> dict[str, Any]:
    """Inputs are CP snapshots and database-verified projections, never LLM output."""
    time(created_at)
    incident_id = incident["incident_id"]
    incident_ref = "ev:v1:cp:incident:" + incident_id
    refs = (
        [incident_ref]
        + [r["evidence_ref"] for r in event_records]
        + [r["evidence_ref"] for r in projections]
    )
    refs = sorted(set(refs))
    if len(refs) > 16:
        raise ValueError("Response evidence budget")
    upstream = [r["attributes"] for r in projections]
    available = sorted({f["specialist"] for f in upstream})
    gaps = list(context_gaps) + [
        k + "_FINDINGS_UNAVAILABLE"
        for k in ("INVESTIGATION", "THREAT_INTEL", "CORRELATION")
        if k not in available
    ]
    gaps += [
        "Business criticality, ownership, shared IP usage and approved change windows are unverified.",
        "No independent confirmation of malicious intent or successful compromise.",
        "Response history contains proposals only; execution and approval history are unavailable.",
    ]
    conflicts = sorted({c for f in upstream for c in f["contradictions"]})
    gaps += [g for f in upstream for g in f["gaps"]]
    investigation = [f for f in upstream if f["specialist"] == "INVESTIGATION"]
    investigated = any(
        f["status"] == "SUCCESS"
        and not f["gaps"]
        and not f["contradictions"]
        and not f["analysis"].get("metric_validation", {}).get("issues")
        for f in investigation
    )
    investigation_support = (
        "DETECTION_REVIEWED" if investigated else "INCOMPLETE" if investigation else "UNAVAILABLE"
    )
    ti = [f for f in upstream if f["specialist"] == "THREAT_INTEL"]
    observations = [o for f in ti for o in f["analysis"].get("observations", [])]
    adverse = [
        o
        for o in observations
        if (o.get("observation") or {}).get("verdict") in {"MALICIOUS", "SUSPICIOUS"}
    ]
    current_reviewed = []
    for o in adverse:
        quality = o.get("quality") or {}
        source = o.get("source") or {}
        observation = o.get("observation") or {}
        try:
            observed_at = (
                observation.get("observed_at")
                or observation.get("last_seen")
                or observation.get("updated_at")
                or observation.get("published_at")
                or observation.get("first_seen")
            )
            if not isinstance(observed_at, str):
                continue
            age = (time(created_at) - time(observed_at)).total_seconds()
            if (
                quality.get("reliability") == "REVIEWED"
                and quality.get("evidence_available") is True
                and quality.get("freshness") == "FRESH"
                and 0 <= age <= source.get("max_age_seconds", 0)
            ):
                current_reviewed.append(o)
        except (ValueError, TypeError, AttributeError):
            pass
    intelligence_quality = (
        "UNAVAILABLE"
        if not ti
        else "CONFLICTING"
        if any(f["contradictions"] for f in ti)
        else "CURRENT_REVIEWED_ADVERSE"
        if current_reviewed
        else "HISTORICAL_OR_UNVERIFIED"
        if adverse
        else "NO_ADVERSE_OBSERVATION"
    )
    correlations = [f for f in upstream if f["specialist"] == "CORRELATION"]
    correlated = any(
        f["analysis"].get("classification") in {"DIRECTLY_RELATED", "POTENTIALLY_RELATED"}
        for f in correlations
    )
    correlation_support = (
        "RELATED_OBSERVATIONS"
        if correlated
        else "WEAK_OR_INSUFFICIENT"
        if correlations
        else "UNAVAILABLE"
    )
    if intelligence_quality == "HISTORICAL_OR_UNVERIFIED":
        gaps.append(
            "Historical or unverified adverse intelligence does not establish current malicious behaviour."
        )
    if correlated:
        gaps.append(
            "Related observations and sequence hypotheses do not prove causality or compromise."
        )
    if len(conflicts) > 32:
        gaps.insert(0, "CONTRADICTION_LIMIT: additional upstream conflicts remain unresolved")
    entities: dict[str, list[str]] = {}
    suspicious = False
    anomaly = False
    for record in event_records:
        raw = record["attributes"]
        suspicious |= raw.get("event_type") in {"PORT_SCAN", "UDP_SCAN", "SYN_FLOOD"}
        anomaly |= raw.get("event_type") == "ML_ANOMALY"
        for key in ("source_address", "destination_address"):
            try:
                value = str(ipaddress.ip_address(raw.get(key)))
            except ValueError:
                gaps.append("An event endpoint is missing or invalid; no IP target inferred.")
                continue
            entities.setdefault(value, []).append(record["evidence_ref"])
    targets = [
        dict(entity="IP", identifier=k, evidence_refs=sorted(set(v)))
        for k, v in sorted(entities.items())
    ][:16]
    classification = "INSUFFICIENT_EVIDENCE"
    status = incident.get("status", "UNKNOWN")
    if status == "FALSE_POSITIVE":
        classification = "BENIGN_OR_AUTHORIZED"
    elif suspicious:
        classification = "SUSPECTED_MALICIOUS"
    elif anomaly:
        classification = "ANOMALOUS_UNCONFIRMED"
    if conflicts and classification != "BENIGN_OR_AUTHORIZED":
        gaps.append("Conflicting findings prevent a definitive threat conclusion.")
    severity = incident.get("severity", "UNKNOWN")
    levels = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    if severity not in levels:
        severity = "UNKNOWN"
    for record in event_records:
        value = record["attributes"].get("severity", "UNKNOWN")
        if value in levels and levels.index(value) > levels.index(severity):
            severity = value
    if len(set(gaps)) > 63:
        gaps = ["EVIDENCE_GAP_LIMIT: additional upstream limitations omitted"] + sorted(set(gaps))[
            :63
        ]
    assessment = dict(
        assessment_id="assessment-" + digest([task_id, incident_id, refs])[:32],
        classification=classification,
        severity=severity,
        evidence_sufficiency="PARTIAL" if event_records else "INSUFFICIENT",
        affected_entities=targets,
        evidence_refs=refs,
        rationale="Severity is the maximum persisted incident/detection severity, not a model conclusion. Detection and correlation establish observations, not malicious intent. Reputation alone never confirms a current attack. FALSE_POSITIVE reflects the persisted analyst disposition.",
        gaps=sorted(set(gaps))[:64],
        contradictions=conflicts[:32],
        available_specialists=available,
        investigation_support=investigation_support,
        intelligence_quality=intelligence_quality,
        correlation_support=correlation_support,
        operational_context="UNVERIFIED",
        threat_confidence="UNASSESSED_NOT_PROBABILITY",
    )
    selection = []
    if status not in {"FALSE_POSITIVE", "RESOLVED", "CLOSED"}:
        selection = [("REVIEW_INCIDENT", "RECOMMENDATION")]
        if suspicious or anomaly or current_reviewed or correlated:
            selection += [
                ("PRESERVE_EVIDENCE", "REQUIRES_APPROVAL"),
                ("INCREASE_MONITORING", "REQUIRES_APPROVAL"),
            ]
        if severity in {"HIGH", "CRITICAL"} or conflicts:
            selection += [("NOTIFY_ANALYST", "RECOMMENDATION")]
        if catalogue_version == VERSION and any(
            r["attributes"].get("event_type") in {"PORT_SCAN", "UDP_SCAN", "SYN_FLOOD"}
            for r in event_records
        ):
            selection.append((SANDBOX_ACTION, "REQUIRES_APPROVAL"))
        # A rejected containment alternative makes the missing safeguards explicit.
        if suspicious and targets:
            selection += [("BLOCK_IP", "NOT_RECOMMENDED")]
    observation_summary = (
        ", ".join(
            sorted({str(r["attributes"].get("event_type", "UNKNOWN"))[:128] for r in event_records})
        )
        or "no usable event"
    )
    basis = f"{len(event_records)} analyzed events ({observation_summary}); severity {severity}; assessment {classification}."
    reasons = {
        SANDBOX_ACTION: "Record a minimal redacted summary for the incident review.",
        "REVIEW_INCIDENT": "Resolve missing intent, ownership and operational context before intervention.",
        "PRESERVE_EVIDENCE": "Retain supporting observations for corroboration and contradiction review, subject to retention and collection approval.",
        "INCREASE_MONITORING": f"Observe recurrence; intelligence quality {intelligence_quality}, correlation support {correlation_support}. Confirm monitoring cost and privacy scope first.",
        "NOTIFY_ANALYST": "Request timely human triage because severity is high/critical or upstream contradictions remain unresolved.",
        "BLOCK_IP": "Containment is not recommended: malicious intent, source ownership, shared use and service dependencies are unverified.",
    }
    action_catalogue = catalogue(catalogue_version)
    specs = {s["action_type"]: s for s in action_catalogue}
    actions = []
    for kind, recommendation in selection:
        spec = specs[kind]
        target: dict[str, Any] = dict(
            entity="INCIDENT", identifier=incident_id, evidence_refs=[incident_ref]
        )
        if kind == "BLOCK_IP":
            # Never choose a destination or an arbitrary model-provided target.
            sources = {
                str(ipaddress.ip_address(r["attributes"]["source_address"]))
                for r in event_records
                if r["attributes"].get("source_address")
                and _valid_ip(r["attributes"]["source_address"])
            }
            source_target = next((t for t in targets if t["identifier"] in sources), None)
            if source_target is None:
                continue
            target = source_target
        support = sorted(set([incident_ref] + target["evidence_refs"]))
        actions.append(
            dict(
                schema_version="action_request.v2",
                action_request_id="proposal-" + digest([task_id, kind, target])[:32],
                task_id=task_id,
                incident_id=incident_id,
                action_type=kind,
                target=target,
                justification=basis + " " + reasons[kind],
                evidence_refs=support,
                assessment_ref=assessment["assessment_id"],
                expected_security_benefit=spec["benefit"],
                operational_impact=spec["impact"],
                security_risk={"BLOCK_IP": "HIGH", SANDBOX_ACTION: "LOW"}.get(kind, "UNKNOWN"),
                operational_risk=spec["operational_risk"],
                reversibility=spec["reversibility"],
                rollback_instructions=spec["rollback"],
                rollback_obstacles="Unknown baseline, access permissions, external changes or unavailable owners can prevent rollback.",
                verification=[
                    "Verify current evidence, target ownership, shared usage and business criticality.",
                    "Confirm an approved change window, responsible operator and rollback baseline before implementation.",
                    "After reversal verify service health, legitimate connectivity and continued threat monitoring.",
                ],
                required_permissions=["ANALYST_REVIEW", "NETWORK_ADMIN"]
                if kind == "BLOCK_IP"
                else ["ANALYST_REVIEW"],
                human_approval_required=True,
                policy_authorization="NOT_EVALUATED",
                execution_support="UNSUPPORTED",
                recommendation_status=recommendation,
                created_at=created_at,
                expires_at=(time(created_at) + timedelta(hours=1)).isoformat(),
            )
        )
    return dict(
        schema_version="response_report.v1",
        task_id=task_id,
        incident_id=incident_id,
        catalogue_version=catalogue_version,
        assessment=assessment,
        actions=actions,
        catalogue=action_catalogue,
        strategy="No new action: respect the persisted incident disposition."
        if not actions
        else "Prioritize analyst review, then bounded evidence preservation and monitoring. These leave possible threats uncontained; urgent analyst review is needed for high severity. Containment lacks verified intent and operational prerequisites.",
        context_gaps=list(context_gaps),
        reasoning_mode=reasoning_mode,
        created_at=created_at,
        policy_authorization="NOT_EVALUATED",
    )


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_model_actions(
    actions: Sequence[dict[str, Any]], report: dict[str, Any], included_refs: AbstractSet[str]
) -> None:
    allowed = report["actions"]
    if len(actions) > 6 or len({a["action_request_id"] for a in actions}) != len(actions):
        raise ValueError("Duplicate or excessive model proposals")
    for action in actions:
        if action not in allowed or not set(action["evidence_refs"]) <= included_refs:
            raise ValueError(
                "Model changed a deterministic restriction or proposed an unknown target"
            )
