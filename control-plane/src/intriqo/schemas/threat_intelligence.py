"""Independent consumer of task-bound deterministic intelligence evidence."""

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from intriqo.schemas.evidence import canonical, validate_schema

EVIDENCE = json.loads(Path(__file__).with_name("threat_intelligence_evidence_v1.json").read_text())
REPORT = json.loads(Path(__file__).with_name("threat_intelligence_report_v1.json").read_text())
PREFIX = "ev:v1:tool:threat-intel:"


def normalized_observation(original, kind):
    value = original.strip(" \t\r\n")
    if any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError("Control character")

    def domain(name):
        name = name.lower().removesuffix(".")
        if (
            not name.isascii()
            or len(name) > 253
            or "." not in name
            or re.fullmatch(r"[0-9.]+", name)
        ):
            raise ValueError("Domain")
        if any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in name.split(".")
        ):
            raise ValueError("Domain")
        for label in name.split("."):
            if (
                label.startswith("xn--")
                and label.encode().decode("idna").encode("idna").decode() != label
            ):
                raise ValueError("IDNA")
        return name

    if kind in {"IPV4", "IPV6"}:
        if "%" in value:
            raise ValueError("Scoped address")
        address = ipaddress.ip_address(value)
        if kind != f"IPV{address.version}":
            raise ValueError("Address family")
        return address.compressed
    if kind in {"SHA256", "SHA1", "MD5"}:
        length = {"SHA256": 64, "SHA1": 40, "MD5": 32}[kind]
        if not re.fullmatch(f"[0-9a-fA-F]{{{length}}}", value):
            raise ValueError("Hash")
        return value.lower()
    if kind == "DOMAIN":
        return domain(value)
    if kind != "URL":
        raise ValueError("Kind")
    parsed = urlsplit(value)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or "\\" in value
        or "%" in parsed.netloc
    ):
        raise ValueError("URL")
    port = parsed.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Port")
    try:
        address = ipaddress.ip_address(parsed.hostname)
        host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    except ValueError:
        host = domain(parsed.hostname)
    if port is not None:
        host += f":{port}"
    return urlunsplit((parsed.scheme.lower(), host, parsed.path, parsed.query, parsed.fragment))


def validate_quality(observation, source, quality, retrieved_at):
    def date(value):
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None or result.utcoffset() is None:
            raise ValueError("Naive timestamp")
        return result

    retrieval = date(retrieved_at)
    now = datetime.now(timezone.utc)
    if retrieval > now:
        raise ValueError("Future retrieval")
    dates = {
        k: date(observation[k])
        for k in ("observed_at", "published_at", "updated_at", "first_seen", "last_seen")
        if observation.get(k)
    }
    # FRESH assertions require valid temporal bounds at retrieval. STALE may be
    # recalculated later on cached observations and is conservatively accepted.
    if quality["freshness"] == "FRESH":
        anchor = dates.get("updated_at", dates.get("published_at", dates.get("observed_at")))
        if (
            anchor is None
            or any(d > now for d in dates.values())
            or (
                dates.get("first_seen")
                and dates.get("last_seen")
                and dates["first_seen"] > dates["last_seen"]
            )
            or (retrieval - anchor).total_seconds() > source["max_age_seconds"]
            or (
                dates.get("last_seen")
                and (retrieval - dates["last_seen"]).total_seconds() > source["max_age_seconds"]
            )
        ):
            raise ValueError("Unsupported freshness")
    if quality["evidence_available"] != bool(observation.get("supporting_observation")):
        raise ValueError("Unsupported evidence availability")


def validate_intelligence(task, payload):
    records = [r for r in payload.evidence if r.get("evidence_ref", "").startswith(PREFIX)]
    report = payload.finding_metadata.get("threat_intelligence")
    if not records and report is None:
        return
    try:
        if task.task_type != "THREAT_INTEL" or report is None:
            raise ValueError("Wrong task type")
        canonical(report)
        validate_schema(report, REPORT, REPORT)
        if payload.confidence != 0.0 or payload.status != "INCONCLUSIVE":
            raise ValueError("Unassessed compatibility outcome")
        if len(records) > 60:
            raise ValueError("Evidence limit")
        original = {
            r["evidence_ref"]: r
            for r in payload.evidence
            if r.get("source_environment") == "CONTROL_PLANE"
        }
        intelligence = {r["evidence_ref"]: r for r in records}
        if set(report["intelligence_refs"]) != set(intelligence) or len(intelligence) != len(
            records
        ):
            raise ValueError("Report reference mismatch")
        assessments = []
        for record in records:
            attrs = record["attributes"]
            validate_schema(attrs, EVIDENCE, EVIDENCE)
            indicator = attrs["indicator"]
            if record.get("collection_timestamp") != attrs["retrieved_at"] or record.get(
                "observed_at"
            ) != (attrs["observation"].get("observed_at") if attrs["observation"] else None):
                raise ValueError("Observation timestamp mismatch")
            parents = attrs["parent_refs"]
            if (
                attrs["task_id"] != task.task_id
                or attrs["incident_id"] != task.incident_id
                or record["kind"] != "TOOL_RESULT"
                or record["source_environment"] != "DETERMINISTIC_TOOL"
                or record["evidence_ref"] != PREFIX + hashlib.sha256(canonical(attrs)).hexdigest()
                or not set(parents) <= set(original)
                or not set(indicator["evidence_refs"]) <= set(parents)
                or indicator["indicator_id"]
                != hashlib.sha256(
                    f"{indicator['kind']}:{indicator['normalized']}".encode()
                ).hexdigest()
            ):
                raise ValueError("Invalid provenance")
            # Source indicators must have occurred in explicitly supported event fields.
            keys = {
                "source_address": {"IPV4", "IPV6"},
                "destination_address": {"IPV4", "IPV6"},
                "source_ip": {"IPV4", "IPV6"},
                "destination_ip": {"IPV4", "IPV6"},
                "domain": {"DOMAIN"},
                "fqdn": {"DOMAIN"},
                "dns_query": {"DOMAIN"},
                "url": {"URL"},
                "sha256": {"SHA256"},
                "sha1": {"SHA1"},
                "md5": {"MD5"},
            }
            observed = []
            for ref in indicator["evidence_refs"]:
                matching = []
                event = original[ref]["attributes"]
                if original[ref]["kind"] not in {"EVENT", "RELATED_EVENT"}:
                    raise ValueError("Not network evidence")
                for node in (event, event.get("details", {})):
                    if isinstance(node, dict):
                        for key, value in node.items():
                            if indicator["kind"] not in keys.get(key, set()) or not isinstance(
                                value, str
                            ):
                                continue
                            try:
                                if (
                                    normalized_observation(value, indicator["kind"])
                                    == indicator["normalized"]
                                ):
                                    matching.append(value)
                            except (ValueError, UnicodeError):
                                continue
                if not matching:
                    raise ValueError("Indicator absent from cited event")
                observed.extend(matching)
            if indicator["normalized"] != normalized_observation(
                indicator["original"], indicator["kind"]
            ):
                raise ValueError("Normalization mismatch")
            if indicator["original"] not in observed:
                raise ValueError("Invented indicator")
            if attrs["category"] == "SOURCE_OBSERVATION":
                observation = attrs["observation"]
                source = attrs["source"]
                quality = attrs["quality"]
                if (
                    not observation
                    or not source
                    or not quality
                    or attrs["assessment"] is not None
                    or bool(attrs["mappings"])
                    or observation["source_id"] != source["source_id"]
                    or observation["indicator"] != indicator["normalized"]
                    or observation["kind"] != indicator["kind"]
                    or quality["independence_group"] != source["independence_group"]
                    or quality["reliability"] != source["reliability"]
                    or quality["authenticity"] != source["authenticity"]
                ):
                    raise ValueError("Source identity mismatch")
                validate_quality(observation, source, quality, attrs["retrieved_at"])
            else:
                assessment = attrs["assessment"]
                if (
                    not assessment
                    or attrs["observation"] is not None
                    or attrs["source"] is not None
                    or attrs["quality"] is not None
                    or assessment["indicator_id"] != indicator["indicator_id"]
                ):
                    raise ValueError("Invalid assessment")
                if not set(assessment["evidence_refs"]) <= set(original) | set(intelligence):
                    raise ValueError("Missing support")
                supporting = [
                    intelligence[r]["attributes"]
                    for r in assessment["evidence_refs"]
                    if r in intelligence
                ]
                expected_support = {
                    ref
                    for ref, item in intelligence.items()
                    if item["attributes"]["category"] == "SOURCE_OBSERVATION"
                    and item["attributes"]["indicator"]["indicator_id"] == indicator["indicator_id"]
                }
                if (
                    set(assessment["evidence_refs"])
                    != set(indicator["evidence_refs"]) | expected_support
                ):
                    raise ValueError("Assessment omitted available intelligence")
                if any(
                    s["category"] != "SOURCE_OBSERVATION"
                    or s["indicator"]["indicator_id"] != indicator["indicator_id"]
                    for s in supporting
                ):
                    raise ValueError("Foreign indicator support")
                verdicts = {s["observation"]["verdict"] for s in supporting}
                conflict = "BENIGN" in verdicts and bool(verdicts & {"MALICIOUS", "SUSPICIOUS"})
                usable = [
                    s
                    for s in supporting
                    if s["quality"]["freshness"] == "FRESH"
                    and s["quality"]["reliability"] == "REVIEWED"
                    and s["quality"]["authenticity"] == "OPERATOR_CONFIGURED"
                    and s["quality"]["evidence_available"]
                ]
                groups = {
                    s["quality"]["independence_group"]
                    for s in usable
                    if s["observation"]["verdict"] in {"MALICIOUS", "SUSPICIOUS"}
                }
                expected = (
                    "UNKNOWN"
                    if conflict
                    else "SUSPICIOUS"
                    if len(groups) >= 2
                    else "UNKNOWN"
                    if usable
                    else "INSUFFICIENT_EVIDENCE"
                )
                if (
                    assessment["classification"] != expected
                    or assessment["evidence_strength"]
                    != (
                        "CONFLICTING"
                        if conflict
                        else "CORROBORATED"
                        if len(groups) >= 2
                        else "LIMITED"
                        if usable
                        else "NONE"
                    )
                    or conflict
                    and not assessment["contradictions"]
                ):
                    raise ValueError("Unsupported classification")
                assessments.append(assessment)
            for mapping in attrs["mappings"]:
                if (
                    mapping["attack_id"] != "T1046"
                    or mapping["status"] != "HYPOTHESIS"
                    or not set(mapping["evidence_refs"]) <= set(parents)
                ):
                    raise ValueError("Unsupported mapping")
                for ref in mapping["evidence_refs"]:
                    event = original[ref]["attributes"]
                    details = event.get("details", {})
                    ports = details.get(
                        "ports", details.get("destination_ports", details.get("targeted_ports"))
                    )
                    if (
                        event.get("event_type")
                        not in {"PORT_SCAN", "UDP_SCAN", "PORT_SCAN_DETECTED"}
                        or not isinstance(ports, list)
                        or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
                        or len(set(ports)) < 2
                    ):
                        raise ValueError("No mapping behavior")
        if report["assessments"] != assessments or report["indicator_count"] != len(assessments):
            raise ValueError("Report assessment mismatch")
    except (ValueError, TypeError, KeyError, AttributeError):
        raise ValueError("Invalid threat intelligence evidence/report") from None
