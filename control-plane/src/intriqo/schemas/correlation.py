"""Independent graph consumer: schemas alone never establish relationships."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from intriqo.schemas.evidence import canonical, validate_schema
from intriqo.schemas.threat_intelligence import normalized_observation

SCHEMA = json.loads(Path(__file__).with_name("correlation_graph_v1.json").read_text())
PREFIX = "ev:v1:tool:correlation:"
FINDING_PREFIX = "ev:v1:tool:correlation-finding:"


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def time(value):
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None or result.utcoffset() is None:
            return None
        return result.astimezone(timezone.utc)
    except (ValueError, TypeError, AttributeError):
        return None


def facts(record):
    raw = record["attributes"]
    entities = {}
    roles = {}
    fields = {
        "source_address": "IP",
        "destination_address": "IP",
        "source_ip": "IP",
        "destination_ip": "IP",
        "domain": "DOMAIN",
        "fqdn": "DOMAIN",
        "dns_query": "DOMAIN",
        "url": "URL",
        "sha256": "SHA256",
        "sha1": "SHA1",
        "md5": "MD5",
    }
    import ipaddress

    for data in (raw, raw.get("details", {})):
        if not isinstance(data, dict):
            continue
        for key, kind in fields.items():
            value = data.get(key)
            if not isinstance(value, str):
                continue
            try:
                if kind == "IP":
                    kind = "IPV" + str(ipaddress.ip_address(value.strip()).version)
                normalized = normalized_observation(value, kind)
            except (ValueError, UnicodeError):
                continue
            identity = sha(kind + ":" + normalized)
            entities[identity] = (kind, normalized)
            if key in {"source_address", "source_ip"}:
                roles.setdefault("source", set()).add(identity)
            if key in {"destination_address", "destination_ip"}:
                roles.setdefault("destination", set()).add(identity)
        for key in (
            "source_port",
            "destination_port",
            "target_port",
            "protocol",
            "transport_protocol",
            "host",
            "hostname",
        ):
            value = data.get(key)
            if key.endswith("port"):
                if type(value) is not int or not 1 <= value <= 65535:
                    continue
                kind, value = "PORT", str(value)
            elif key in {"protocol", "transport_protocol"}:
                if not isinstance(value, str) or value.upper() not in {
                    "TCP",
                    "UDP",
                    "ICMP",
                    "ICMPV6",
                }:
                    continue
                kind, value = "PROTOCOL", value.upper()
            else:
                if (
                    not isinstance(value, str)
                    or not value
                    or len(value) > 128
                    or any(ord(c) < 33 for c in value)
                ):
                    continue
                kind = "HOST"
            entities[sha(kind + ":" + value)] = (kind, value)
    entities = dict(list(entities.items())[:12])
    roles = {k: next(iter(v)) if len(v) == 1 else None for k, v in roles.items()}
    return {
        "entities": entities,
        "source": roles.get("source") if roles.get("source") in entities else None,
        "destination": roles.get("destination") if roles.get("destination") in entities else None,
        "type": str(raw.get("event_type") or "UNKNOWN")[:128],
        "time": time(raw.get("timestamp", record.get("observed_at"))),
    }


def validate_correlation(task, payload):
    records = {r["evidence_ref"]: r for r in payload.evidence if "evidence_ref" in r}
    graphs = [r for ref, r in records.items() if ref.startswith(PREFIX)]
    summary = payload.finding_metadata.get("correlation")
    if not graphs and summary is None:
        if any(ref.startswith(FINDING_PREFIX) for ref in records) and not (task.task_type == "THREAT_INTEL" and getattr(task, "workflow_id", None)):
            raise ValueError("Unattached finding projections")
        return
    try:
        if (
            task.task_type != "CORRELATION"
            or len(graphs) != 1
            or payload.confidence != 0.0
            or payload.status != "INCONCLUSIVE"
        ):
            raise ValueError("Correlation task/result mismatch")
        record = graphs[0]
        graph = record["attributes"]
        validate_schema(graph, SCHEMA, SCHEMA)
        canonical(graph)
        if (
            graph["task_id"] != task.task_id
            or graph["incident_id"] != task.incident_id
            or record["evidence_ref"] != PREFIX + hashlib.sha256(canonical(graph)).hexdigest()
            or record["kind"] != "TOOL_RESULT"
            or record["source_environment"] != "DETERMINISTIC_TOOL"
        ):
            raise ValueError("Graph identity")
        originals = set(records) - {record["evidence_ref"]}
        if any(
            not ref.startswith(("ev:v1:cp:event:", "ev:v1:cp:incident:", FINDING_PREFIX))
            for ref in originals
        ):
            raise ValueError("Unsupported graph evidence")
        if set(graph["evidence_refs"]) != originals or len(graph["evidence_refs"]) != len(
            originals
        ):
            raise ValueError("Graph provenance")
        events = {
            ref: facts(r)
            for ref, r in records.items()
            if r["kind"] == "EVENT" and ref.startswith("ev:v1:cp:event:")
        }
        findings = {
            ref: r["attributes"] for ref, r in records.items() if ref.startswith(FINDING_PREFIX)
        }
        policy = graph["policy"]
        if (
            len(events) > policy["max_events"]
            or len(findings) > policy["max_findings"]
            or len(graph["relationships"]) > policy["max_relationships"]
        ):
            raise ValueError("Policy bound")
        nodes = {n["node_id"]: n for n in graph["nodes"]}
        if len(nodes) != len(graph["nodes"]):
            raise ValueError("Duplicate node")
        entities = {key: value for e in events.values() for key, value in e["entities"].items()}
        entity_ids = set(sorted(entities)[: policy["max_entities"]])
        incident_ref = "ev:v1:cp:incident:" + task.incident_id
        if incident_ref not in records:
            raise ValueError("Missing incident")
        intel_nodes = {}
        for finding_ref, finding in findings.items():
            for item in finding.get("intelligence", []):
                key = "intelligence:" + sha(finding_ref + "|" + item["observation_ref"])
                intel_nodes[key] = (finding_ref, item)
        capacity = max(0, 64 - (1 + len(events) + len(entity_ids) + len(findings)))
        intel_nodes = dict(list(intel_nodes.items())[: min(8, capacity)])
        for ref, node in nodes.items():
            if node["kind"] == "HYPOTHESIS":
                if (
                    node["attack_id"] != "T1046"
                    or node["attack_reference"] != "https://attack.mitre.org/techniques/T1046/"
                    or node["knowledge_version"] != "3.2; reviewed 2026-12-03"
                ):
                    raise ValueError("Attack knowledge provenance")
            elif any(
                node.get(k) is not None
                for k in ("attack_id", "attack_reference", "knowledge_version")
            ):
                raise ValueError("Unsupported attack mapping")
            if not set(node["evidence_refs"]) <= originals:
                raise ValueError("Node provenance")
            if node["kind"] == "EVENT":
                if (
                    ref not in events
                    or node["label"] != events[ref]["type"]
                    or node["evidence_refs"] != [ref]
                ):
                    raise ValueError("Event node")
            elif node["kind"] == "INCIDENT":
                if ref != incident_ref or node["evidence_refs"] != [ref]:
                    raise ValueError("Incident node")
            elif node["kind"] == "FINDING":
                if (
                    ref not in findings
                    or node["evidence_refs"] != [ref]
                    or node["label"] != findings[ref]["agent_name"]
                ):
                    raise ValueError("Finding node")
            elif node["kind"] == "ENTITY":
                key = ref.removeprefix("entity:")
                if (
                    key not in entity_ids
                    or ref != "entity:" + key
                    or node["label"] != ":".join(entities[key])
                ):
                    raise ValueError("Entity node")
                if set(node["evidence_refs"]) != {
                    r for r, e in events.items() if key in e["entities"]
                }:
                    raise ValueError("Entity support")
            elif node["kind"] == "INTELLIGENCE":
                if ref not in intel_nodes or node["evidence_refs"] != [intel_nodes[ref][0]]:
                    raise ValueError("Intelligence node provenance")
                item = intel_nodes[ref][1]
                if (
                    node["label"]
                    != f"{item['source_id']}: {item['verdict']}; {item['freshness']}; source assertion only."
                ):
                    raise ValueError("Intelligence assertion")
            elif node["kind"] == "HYPOTHESIS":
                if (
                    node["label"]
                    != "T1046-compatible enumeration followed by another observation; later attack stage unknown."
                ):
                    raise ValueError("Unsupported attack attribution")
                if not any(
                    r["target"] == ref and r["relationship_type"] == "SUPPORTS_HYPOTHESIS"
                    for r in graph["relationships"]
                ):
                    raise ValueError("Unsupported isolated hypothesis")
                if len(node["evidence_refs"]) != 2 or not set(node["evidence_refs"]) <= set(events):
                    raise ValueError("Hypothesis support")
        expected_nodes = (
            set(intel_nodes)
            | set(events)
            | set(findings)
            | {incident_ref}
            | {"entity:" + k for k in entity_ids}
        )
        if {r for r, n in nodes.items() if n["kind"] != "HYPOTHESIS"} != expected_nodes:
            raise ValueError("Missing graph nodes")
        order = sorted(events, key=lambda r: (events[r]["time"] is None, events[r]["time"] or 0, r))
        if [e["event_ref"] for e in graph["timeline"]] != order:
            raise ValueError("Timeline order")
        for rank, entry in enumerate(graph["timeline"]):
            ref = entry["event_ref"]
            event = events[ref]
            observed = event["time"]
            fr = sorted(r for r, f in findings.items() if "ev:v1:cp:event:" + f["event_id"] == ref)
            status = (
                "UNKNOWN"
                if observed is None
                else "TIED"
                if sum(e["time"] == observed for e in events.values()) > 1
                else "KNOWN"
            )
            if (
                entry["timestamp"] != (observed.isoformat() if observed else None)
                or entry["event_type"] != event["type"]
                or entry["ordering"] != status
                or entry["order"] != (rank if observed else None)
                or entry["finding_refs"] != fr
                or entry["evidence_refs"] != [ref] + fr
                or set(entry["entity_refs"])
                != {"entity:" + k for k in event["entities"] if k in entity_ids}
            ):
                raise ValueError("Timeline assertion")
        ids = set()
        for relation in graph["relationships"]:
            a, b = relation["source"], relation["target"]
            kind = relation["relationship_type"]
            support = set(relation["evidence_refs"])
            if (
                relation["relationship_id"] in ids
                or a not in nodes
                or b not in nodes
                or not support <= originals
            ):
                raise ValueError("Relationship references")
            ids.add(relation["relationship_id"])
            expected_status = "DETERMINISTIC"
            expected_class = "DIRECTLY_RELATED"
            if kind == "RELATED_INTELLIGENCE":
                if a not in intel_nodes or b != intel_nodes[a][0] or support != {b}:
                    raise ValueError("Intelligence relationship")
                ts = [None, None]
                distance = None
                method = "persisted-intelligence-membership.v1"
                rid = sha(a + "|" + b)
            elif kind == "FINDING_INDICATOR":
                if (
                    a not in findings
                    or b not in events
                    or support != {a, b}
                    or relation["entity_id"] not in findings[a]["indicators"]
                    or relation["entity_id"] not in events[b]["entities"]
                ):
                    raise ValueError("Finding indicator support")
                ts = [None, events[b]["time"].isoformat() if events[b]["time"] else None]
                distance = None
                method = "normalized-finding-indicator.v1"
                rid = sha(a + "|" + b + "|" + relation["entity_id"])
            elif kind == "RELATED_FINDING":
                if (
                    a not in findings
                    or b != "ev:v1:cp:event:" + findings[a]["event_id"]
                    or b not in events
                    or support != {a, b}
                ):
                    raise ValueError("Finding assignment")
                ts = [None, events[b]["time"].isoformat() if events[b]["time"] else None]
                distance = None
                method = "persisted-finding-assignment.v1"
                rid = sha(a + "|" + b)
            else:
                refs = nodes[b]["evidence_refs"] if kind == "SUPPORTS_HYPOTHESIS" else [a, b]
                if len(refs) != 2 or any(r not in events for r in refs) or support != set(refs):
                    raise ValueError("Event relationship support")
                left, right = (events[r] for r in refs)
                ts = [e["time"].isoformat() if e["time"] else None for e in (left, right)]
                distance = (
                    abs((right["time"] - left["time"]).total_seconds())
                    if left["time"] and right["time"]
                    else None
                )
                if distance is not None and distance > policy["window_seconds"]:
                    raise ValueError("Relationship outside window")
                method = "indexed-exact-match.v1"
                rid = sha("|".join([a, b, kind, relation["entity_id"] or ""]))
                if kind in {"SAME_SOURCE_IP", "SAME_DESTINATION_IP", "SHARED_INDICATOR"}:
                    key = relation["entity_id"]
                    if (
                        key not in left["entities"]
                        or key not in right["entities"]
                        or left["entities"][key][0] in {"PORT", "PROTOCOL"}
                    ):
                        raise ValueError("Shared entity")
                    if kind == "SAME_SOURCE_IP" and not left["source"] == right["source"] == key:
                        raise ValueError("Source role")
                    if (
                        kind == "SAME_DESTINATION_IP"
                        and not left["destination"] == right["destination"] == key
                    ):
                        raise ValueError("Destination role")
                elif kind == "TEMPORALLY_ADJACENT":
                    known = [r for r in order if events[r]["time"]]
                    if (
                        distance is None
                        or distance > policy["adjacency_seconds"]
                        or (a, b) not in list(zip(known, known[1:]))
                    ):
                        raise ValueError("Temporal adjacency")
                    expected_class = "WEAKLY_RELATED"
                    method = "ordered-adjacency.v1"
                elif kind == "REPEATED_BEHAVIOUR":
                    if (
                        distance is None
                        or not left["source"]
                        or not left["destination"]
                        or (left["source"], left["destination"], left["type"])
                        != (right["source"], right["destination"], right["type"])
                        or left["type"] == "UNKNOWN"
                    ):
                        raise ValueError("Behavior support")
                    method = "directional-behavior-window.v1"
                elif kind == "SUPPORTS_HYPOTHESIS":
                    raw = records[refs[0]]["attributes"]
                    details = raw.get("details", {})
                    ports = (
                        details.get(
                            "ports", details.get("destination_ports", details.get("targeted_ports"))
                        )
                        if isinstance(details, dict)
                        else None
                    )
                    if (
                        nodes[b]["kind"] != "HYPOTHESIS"
                        or a not in refs
                        or b != "hypothesis:" + sha("|".join(refs))
                        or not left["source"]
                        or not left["destination"]
                        or (left["source"], left["destination"])
                        != (right["source"], right["destination"])
                        or left["type"] not in {"PORT_SCAN", "UDP_SCAN", "PORT_SCAN_DETECTED"}
                        or right["type"]
                        not in {
                            "ML_ANOMALY",
                            "SYN_FLOOD",
                            "CONNECTION_ATTEMPT",
                            "SUSPICIOUS_CONNECTION",
                        }
                        or distance is None
                        or right["time"] <= left["time"]
                        or not isinstance(ports, list)
                        or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
                        or len(set(ports)) < 2
                    ):
                        raise ValueError("Unsupported sequence")
                    expected_status = "HYPOTHESIS"
                    expected_class = "POTENTIALLY_RELATED"
                    method = "partial-sequence.v1"
                    rid = sha(a + "|" + b)
                else:
                    raise ValueError("Unsupported relation")
            if (
                relation["validation_status"] != expected_status
                or relation["classification"] != expected_class
                or relation["observation_timestamps"] != ts
                or relation["delta_seconds"] != distance
                or relation["derivation_method"] != method
                or relation["relationship_id"] != rid
            ):
                raise ValueError("Relationship assertion")
        for pattern in graph["patterns"]:
            refs = pattern["event_refs"]
            if len(set(refs)) != len(refs) or not set(refs) <= set(events):
                raise ValueError("Pattern references")
            values = [events[r] for r in refs]
            if any(
                not e["time"]
                or not e["source"]
                or not e["destination"]
                or (e["source"], e["destination"], e["type"])
                != (values[0]["source"], values[0]["destination"], pattern["event_type"])
                for e in values
            ):
                raise ValueError("Pattern support")
            if [e["time"] for e in values] != sorted(e["time"] for e in values):
                raise ValueError("Pattern order")
            span = (values[-1]["time"] - values[0]["time"]).total_seconds()
            burst = any(
                (values[i + policy["burst_count"] - 1]["time"] - values[i]["time"]).total_seconds()
                <= policy["burst_seconds"]
                for i in range(len(values) - policy["burst_count"] + 1)
            )
            if (
                pattern["count"] != len(values)
                or pattern["span_seconds"] != span
                or span > policy["window_seconds"]
                or pattern["rate_per_minute"] != ((len(values) - 1) * 60 / span if span else None)
                or pattern["burst"] != burst
            ):
                raise ValueError("Pattern measurement")
        contradictions = sorted({c for f in findings.values() for c in f["contradictions"]})[:32]
        if graph["contradictions"] != contradictions:
            raise ValueError("Omitted contradictions")
        kinds = {r["relationship_type"] for r in graph["relationships"]}
        verdict = (
            "INSUFFICIENT_EVIDENCE"
            if len(events) < 2
            else "DIRECTLY_RELATED"
            if kinds
            & {"SAME_SOURCE_IP", "SAME_DESTINATION_IP", "SHARED_INDICATOR", "REPEATED_BEHAVIOUR"}
            else "POTENTIALLY_RELATED"
            if "SUPPORTS_HYPOTHESIS" in kinds
            else "WEAKLY_RELATED"
            if "TEMPORALLY_ADJACENT" in kinds
            else "INSUFFICIENT_EVIDENCE"
        )
        if graph["classification"] != verdict:
            raise ValueError("Correlation classification")
        expected = {
            "schema_version": "correlation_report.v1",
            "graph_ref": record["evidence_ref"],
            "classification": verdict,
            "event_count": len(events),
            "relationship_count": len(graph["relationships"]),
            "reasoning_mode": graph["reasoning_mode"],
            "confidence_interpretation": "UNASSESSED_NOT_PROBABILITY",
        }
        if summary != expected:
            raise ValueError("Correlation report mismatch")
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        raise ValueError("Invalid correlation graph/report") from None
