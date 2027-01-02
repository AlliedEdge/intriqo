"""Bounded, explicit evidence projection and redaction before provider access."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from intriqo_agents.contracts.execution import ExecutionContext
from intriqo_agents.reasoning.contracts import output_schema
from intriqo_agents.reasoning.prompts import Prompt
from intriqo_agents.state.evidence import EvidenceRecord, GroundingAssessment
from intriqo_agents.state.result import AgentResult

SENSITIVE_KEY = re.compile(
    r"^(?:password|passwd|secret|credentials?|authorization|cookies?|api.?key|access.?token|refresh.?token|private.?key|claim.?token|jwt)$",
    re.I,
)
SECRET_TEXT = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._~+/=-]+|sk-[A-Za-z0-9_-]{8,}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|(?:password|api[_-]?key|secret|token)\s*[:=]\s*[^\s,;]+|-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----)"
)


class Redactor:
    def __init__(self, secrets: tuple[str, ...] = ()):
        self._secrets = tuple(value for value in secrets if value)

    def text(self, value: str) -> str:
        for secret in self._secrets:
            value = value.replace(secret, "[REDACTED]")
        return SECRET_TEXT.sub("[REDACTED]", value)

    def value(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: "[REDACTED]" if SENSITIVE_KEY.search(key) else self.value(item)
                for key, item in value.items()
            }
        if isinstance(value, (tuple, list)):
            return [self.value(item) for item in value]
        return self.text(value) if isinstance(value, str) else value

    def contains_secret(self, value: object) -> bool:
        return bool(self.value(value) != value)


@dataclass(frozen=True)
class ContextPackage:
    system: str
    user: str
    included_refs: frozenset[str]
    excluded: dict[str, str]
    byte_count: int
    gaps_present: bool
    contradictions_present: bool


class ContextBuilder:
    def __init__(self, redactor: Redactor):
        self.redactor = redactor

    def build(
        self,
        context: ExecutionContext,
        result: AgentResult,
        authorized_refs: frozenset[str],
        prompt: Prompt,
        budget: int,
        request: str,
    ) -> ContextPackage:
        if result.task_id != context.task.task_id or result.agent_name != context.agent.agent_id:
            raise PermissionError("Reasoning result assignment mismatch")
        if len(request) > 2048 or len(result.evidence) > 128:
            raise ValueError("Reasoning input limit")
        records: dict[str, EvidenceRecord] = {}
        for raw in result.evidence:
            record = EvidenceRecord.from_dict(raw)
            if record.evidence_ref not in authorized_refs:
                raise PermissionError("Evidence is outside execution scope")
            prior = records.get(record.evidence_ref)
            if prior is not None and prior.content_hash != record.content_hash:
                raise ValueError("Conflicting evidence identity")
            records[record.evidence_ref] = record
        grounding = result.metadata.get("grounding")
        if grounding is not None:
            parsed = GroundingAssessment.from_dict(grounding)
            if not set(parsed.evidence_refs) <= set(records):
                raise ValueError("Grounding exceeds supplied evidence")
            grounding = parsed.to_dict()
        else:
            grounding = {"gaps": [], "contradictions": []}
        gaps = self.redactor.value(grounding["gaps"])
        contradictions = self.redactor.value(grounding["contradictions"])
        schema = output_schema(context.agent.agent_type)
        variables: dict[str, Any] = {
            "task": {
                "task_id": context.task.task_id,
                "trace_id": context.task.trace_id,
                "agent_id": context.agent.agent_id,
                "agent_type": context.agent.agent_type.value,
                "incident_id": context.task.incident_id,
                "event_ids": list(context.task.event_ids),
            },
            "evidence": [],
            "gaps": gaps,
            "contradictions": contradictions,
            "exclusions": {ref: "CONTEXT_BUDGET" for ref in records},
            "request": self.redactor.text(request),
            "output_schema": schema,
        }

        def rendered() -> tuple[str, str, int]:
            system, user = prompt.render(variables)
            # Count UTF-8 bytes conservatively; include the separate provider schema.
            size = len(system.encode()) + len(user.encode()) + len(json.dumps(schema).encode())
            return system, user, size

        if rendered()[2] > budget:
            raise ValueError("Mandatory context, gaps and exclusion ledger exceed budget")
        primary = set(context.authorized_evidence_refs)
        ordered = sorted(
            records.values(),
            key=lambda r: (r.evidence_ref not in primary, r.observed_at or "", r.evidence_ref),
        )
        included = set()
        for record in ordered:
            sanitized = self.redactor.value(record.to_dict())
            projection = {
                "evidence_ref": record.evidence_ref,
                "original_content_hash": record.content_hash,
                "kind": record.kind,
                "source_environment": record.source_environment,
                "observed_at": record.observed_at,
                "collection_timestamp": record.collection_timestamp,
                "attributes": sanitized["attributes"],
                "redacted": sanitized != record.to_dict(),
            }
            variables["evidence"].append(projection)
            variables["exclusions"].pop(record.evidence_ref)
            if rendered()[2] > budget:
                variables["evidence"].pop()
                variables["exclusions"][record.evidence_ref] = "CONTEXT_BUDGET"
            else:
                included.add(record.evidence_ref)
        system, user, count = rendered()
        if self.redactor.text(system) != system:
            raise ValueError("Trusted prompt contains a credential")
        return ContextPackage(
            system,
            user,
            frozenset(included),
            dict(variables["exclusions"]),
            count,
            bool(gaps) or bool(variables["exclusions"]),
            bool(contradictions),
        )
