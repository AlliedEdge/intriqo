"""Conservative categorical quality and classification; no universal threat score."""

from collections.abc import Iterable, Sequence
from datetime import datetime

from intriqo_agents.contracts.execution import timestamp
from intriqo_agents.state.evidence import EvidenceRecord
from intriqo_agents.threat_intel.contracts import (
    Assessment,
    EvidenceStrength,
    Freshness,
    Indicator,
    Mapping,
    Observation,
    Quality,
    SourceInfo,
    Verdict,
)


def freshness(observation: Observation, source: SourceInfo, now: datetime) -> Freshness:
    fields = [
        getattr(observation, k)
        for k in ("observed_at", "published_at", "updated_at", "first_seen", "last_seen")
    ]
    dates = [timestamp(v) for v in fields if v is not None]
    if any(v > now for v in dates):
        return "INVALID_TIME"
    if (
        observation.first_seen
        and observation.last_seen
        and timestamp(observation.first_seen) > timestamp(observation.last_seen)
    ):
        return "INVALID_TIME"
    anchor = observation.updated_at or observation.published_at or observation.observed_at
    if anchor is None:
        return "UNKNOWN"
    if (now - timestamp(anchor)).total_seconds() > source.max_age_seconds:
        return "STALE"
    # Refreshing a feed does not make an old sighting current.
    if (
        observation.last_seen
        and (now - timestamp(observation.last_seen)).total_seconds() > source.max_age_seconds
    ):
        return "STALE"
    return "FRESH"


def quality(observation: Observation, source: SourceInfo, now: datetime) -> Quality:
    return Quality(
        reliability=source.reliability,
        authenticity=source.authenticity,
        freshness=freshness(observation, source, now),
        evidence_available=bool(observation.supporting_observation),
        independence_group=source.independence_group,
        false_positive_risk="Shared infrastructure, reassignment, authorized scanning and reporting errors remain possible.",
    )


def assess(
    indicator: Indicator, observations: Sequence[tuple[Observation, Quality]], refs: Iterable[str]
) -> Assessment:
    usable = [
        (o, q)
        for o, q in observations
        if q.freshness == "FRESH"
        and q.reliability == "REVIEWED"
        and q.authenticity == "OPERATOR_CONFIGURED"
        and q.evidence_available
    ]
    reported = {o.verdict for o, q in observations}
    conflict = "BENIGN" in reported and bool(reported & {"MALICIOUS", "SUSPICIOUS"})
    gaps = []
    if not observations:
        gaps.append("No matching source intelligence; absence is not evidence of benignness.")
    if any(q.freshness != "FRESH" for o, q in observations):
        gaps.append("Stale, unknown or invalid observation time prevents current attribution.")
    if any(
        not q.evidence_available
        or q.reliability != "REVIEWED"
        or q.authenticity != "OPERATOR_CONFIGURED"
        for o, q in observations
    ):
        gaps.append("Source support or reliability is insufficient.")
    positive = {q.independence_group for o, q in usable if o.verdict in {"MALICIOUS", "SUSPICIOUS"}}
    verdict: Verdict
    strength: EvidenceStrength
    if conflict:
        verdict = "UNKNOWN"
        strength = "CONFLICTING"
        rationale = "Conflicting source reports require review; no definitive classification."
    elif len(positive) >= 2:
        verdict = "SUSPICIOUS"
        strength = "CORROBORATED"
        rationale = "Two reviewed independent source groups report supported recent concerns; current malicious behavior is not proven."
    elif usable:
        verdict = "UNKNOWN"
        strength = "LIMITED"
        rationale = (
            "Available intelligence does not meet corroboration and incident-proof requirements."
        )
    else:
        verdict = "INSUFFICIENT_EVIDENCE"
        strength = "NONE"
        rationale = "No usable supported current intelligence."
    gaps.append("Current incident intent and malicious behavior are not established by reputation.")
    return Assessment(
        indicator_id=indicator.indicator_id,
        classification=verdict,
        evidence_strength=strength,
        rationale=rationale,
        contradictions=["Benign and adverse source reports disagree."] if conflict else [],
        gaps=gaps,
        evidence_refs=list(refs),
    )


# Small reviewed official catalog, not a claim of full ATT&CK coverage.
CATALOG = {
    "T1046": {
        "technique": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Enumeration of services on remote hosts or network infrastructure.",
        "knowledge_reference": "https://attack.mitre.org/techniques/T1046/",
        "knowledge_version": "3.2; reviewed 2026-12-03",
    }
}


def attack_mappings(records: Iterable[EvidenceRecord]) -> list[Mapping]:
    results = []
    for record in records:
        raw = record.to_dict()["attributes"]
        details = raw.get("details", {})
        if raw.get("event_type") not in {
            "PORT_SCAN",
            "UDP_SCAN",
            "PORT_SCAN_DETECTED",
        } or not isinstance(details, dict):
            continue
        ports = details.get(
            "ports", details.get("destination_ports", details.get("targeted_ports"))
        )
        if (
            not isinstance(ports, list)
            or len(ports) < 2
            or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
            or len(set(ports)) < 2
        ):
            continue
        results.append(
            Mapping(
                attack_id="T1046",
                technique=CATALOG["T1046"]["technique"],
                tactic=CATALOG["T1046"]["tactic"],
                description=CATALOG["T1046"]["description"],
                knowledge_reference=CATALOG["T1046"]["knowledge_reference"],
                knowledge_version=CATALOG["T1046"]["knowledge_version"],
                supporting_observation="Detector records probes to multiple distinct destination ports.",
                evidence_refs=[record.evidence_ref],
                rationale="Observed service enumeration is consistent with T1046; adversarial intent is unproven.",
                status="HYPOTHESIS",
            )
        )
    return results[:4]


def history(indicator: Indicator, records: Iterable[EvidenceRecord]) -> list[str]:
    # Only already authorized event snapshots, never a global intelligence/event query.
    return sorted(
        {
            r.observed_at
            for r in records
            if r.observed_at and r.evidence_ref in indicator.evidence_refs
        }
    )
