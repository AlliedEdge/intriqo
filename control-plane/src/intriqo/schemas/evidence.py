"""Independent consumer validation of investigation_evidence.v1.

The packaged JSON schema is a byte-for-byte copy of the public contract (a test
checks drift). This small validator implements only the keywords in that schema;
unknown keywords fail closed. It introduces no agent runtime dependency.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
from pathlib import Path

SCHEMA = json.loads(Path(__file__).with_name("evidence_v1.json").read_text())
COLLECTION_KEYS = {
    "collectedat", "collectiontimestamp", "collectiontime", "collectedtimestamp",
    "ingestedat", "ingestiontimestamp", "receivedat", "receivedtimestamp",
}


def canonical(value):
    def visit(node, depth=0):
        if depth > 12:
            raise ValueError("Evidence JSON depth exceeds 12")
        if node is None or isinstance(node, bool):
            return
        if isinstance(node, int):
            if not -(2**63) <= node < 2**63:
                raise ValueError("Evidence integer out of bounds")
        elif isinstance(node, float):
            if not math.isfinite(node):
                raise ValueError("Evidence number must be finite")
        elif isinstance(node, str):
            if len(node) > 4096:
                raise ValueError("Evidence string exceeds 4096 characters")
        elif isinstance(node, (dict, list)):
            if len(node) > 128:
                raise ValueError("Evidence container exceeds 128 entries")
            for key, child in (node.items() if isinstance(node, dict) else enumerate(node)):
                if isinstance(node, dict) and (not isinstance(key, str) or len(key) > 128):
                    raise ValueError("Invalid evidence key")
                visit(child, depth + 1)
        else:
            raise ValueError("Evidence must be JSON")
    visit(value)
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(encoded) > 65536:
        raise ValueError("Evidence exceeds 64 KiB")
    return encoded


def validate_schema(value, schema, root=None):
    root = SCHEMA if root is None else root
    schema = {k: v for k, v in schema.items() if k not in {"title", "description", "default", "$defs"}}
    if "$ref" in schema:
        target = root
        for part in schema["$ref"].split("/")[1:]:
            target = target[part]
        validate_schema(value, target, root)
        return
    supported = {"type", "anyOf", "enum", "const", "required", "properties",
                 "additionalProperties", "propertyNames", "maxItems", "minItems", "maxProperties",
                 "items", "maxLength", "minLength", "pattern", "format", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"}
    if set(schema) - supported:
        raise ValueError("Unsupported evidence schema keyword")
    if "anyOf" in schema:
        for option in schema["anyOf"]:
            try:
                validate_schema(value, option, root)
                return
            except ValueError:
                pass
        raise ValueError("Evidence value violates schema")
    types = {"null": value is None, "boolean": isinstance(value, bool),
             "integer": type(value) is int, "number": type(value) in (int, float),
             "string": isinstance(value, str), "object": isinstance(value, dict),
             "array": isinstance(value, list)}
    declared = schema.get("type", list(types))
    if not any(types[t] for t in ([declared] if isinstance(declared, str) else declared)):
        raise ValueError("Evidence field has invalid type")
    if "const" in schema and value != schema["const"]:
        raise ValueError("Unsupported evidence version")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError("Invalid evidence enum")
    if isinstance(value, dict):
        if set(schema.get("required", [])) - set(value):
            raise ValueError("Evidence is missing required fields")
        if len(value) > schema.get("maxProperties", len(value)):
            raise ValueError("Evidence object too large")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, child in value.items():
            if "propertyNames" in schema:
                validate_schema(key, schema["propertyNames"], root)
            if key in properties:
                validate_schema(child, properties[key], root)
            elif additional is False:
                raise ValueError("Evidence contains unsupported fields")
            elif isinstance(additional, dict):
                validate_schema(child, additional, root)
    elif isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            raise ValueError("Evidence array size invalid")
        for child in value:
            validate_schema(child, schema.get("items", {}), root)
    elif isinstance(value, str):
        if not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value)):
            raise ValueError("Evidence string length invalid")
        if "pattern" in schema and re.fullmatch(schema["pattern"], value) is None:
            raise ValueError("Evidence string format invalid")
        if schema.get("format") == "date-time":
            datetime.fromisoformat(value.replace("Z", "+00:00"))
    elif type(value) in (int, float):
        if ("exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]) or ("exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]):
            raise ValueError("Evidence number outside exclusive bound")
        if not math.isfinite(value) or not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            raise ValueError("Evidence number out of bounds")


def _without_collection_times(value):
    if isinstance(value, dict):
        return {key: _without_collection_times(child) for key, child in value.items()
                if key.lower().replace("_", "") not in COLLECTION_KEYS}
    if isinstance(value, list):
        return [_without_collection_times(child) for child in value]
    return value


def validate_record(record):
    canonical(record)
    validate_schema(record, SCHEMA["definitions"]["EvidenceRecord"])
    ref, kind, source = record["evidence_ref"], record["kind"], record["source_environment"]
    if (source == "CONTROL_PLANE" and not ref.startswith("ev:v1:cp:")) or (
            source == "DETERMINISTIC_TOOL" and not ref.startswith("ev:v1:tool:")):
        raise ValueError("Evidence source does not match reference")
    if kind == "TOOL_RESULT" and source not in {"DETERMINISTIC_TOOL", "TEST_FIXTURE"}:
        raise ValueError("Invalid tool evidence source")
    stable = {"kind": kind, "source_environment": source, "observed_at": record["observed_at"],
              "attributes": _without_collection_times(record["attributes"])}
    if hashlib.sha256(canonical(stable)).hexdigest() != record["content_hash"]:
        raise ValueError("Evidence content hash mismatch")


def validate_evidence(records, grounding=None):
    if len(records) > 256:
        raise ValueError("Too many evidence records")
    seen = {}
    for record in records:
        canonical(record)
        # Legacy unversioned observations remain unverified, never promoted to v1.
        if any(key in record for key in ("evidence_ref", "content_hash", "source_environment")):
            validate_record(record)
            ref = record["evidence_ref"]
            if ref in seen and seen[ref] != record["content_hash"]:
                raise ValueError("Conflicting evidence hashes for one reference")
            seen[ref] = record["content_hash"]
    if grounding is not None:
        schema = {k: v for k, v in SCHEMA.items()
                  if k not in {"$schema", "$id", "title", "description", "definitions"}}
        validate_schema(grounding, schema)
        refs = grounding["evidence_refs"]
        if len(refs) != len(set(refs)) or set(refs) != set(seen):
            raise ValueError("Grounding references do not match evidence")
        unique, total, duplicates = (grounding[k] for k in (
            "deduplicated_evidence_count", "input_evidence_count", "duplicate_evidence_count"))
        if unique != len(refs) or duplicates != total - unique:
            raise ValueError("Invalid grounding counts")
        for item in (*grounding["conclusions"], *grounding["gaps"], *grounding["contradictions"]):
            if len(item["evidence_refs"]) != len(set(item["evidence_refs"])) or set(item["evidence_refs"]) - set(refs):
                raise ValueError("Grounding cites missing or duplicate evidence")
    return records
