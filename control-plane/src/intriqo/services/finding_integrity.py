"""Deterministic finding scope and evidence integrity checks under a task row lock."""
from __future__ import annotations

import json
import logging

from sqlalchemy import select

from intriqo.db.models.incident import IncidentEvent
from intriqo.repositories.events import EventRepository
from intriqo.schemas.evidence import validate_evidence
from intriqo.schemas.execution import validate_execution_receipt
from intriqo.schemas.reasoning import validate_reasoning_receipt

logger = logging.getLogger("intriqo.security")


class FindingIntegrityError(ValueError):
    pass


async def validate_finding_scope(db, task, payload, actor):
    try:
        if payload.event_id is not None and payload.event_id != task.event_id:
            raise ValueError("Finding event does not match assigned task")
        if payload.incident_id is not None and payload.incident_id != task.incident_id:
            raise ValueError("Finding incident does not match assigned task")
        linked = set()
        if task.incident_id:
            linked = set((await db.scalars(select(IncidentEvent.event_id).where(
                IncidentEvent.incident_id == task.incident_id))).all())
            if task.event_id and task.event_id not in linked:
                raise ValueError("Assigned event is not a member of assigned incident")
        allowed_events = linked | ({task.event_id} if task.event_id else set())
        allowed_refs = {f"ev:v1:cp:event:{value}" for value in allowed_events}
        if task.incident_id:
            allowed_refs.add(f"ev:v1:cp:incident:{task.incident_id}")
        validate_evidence(payload.evidence, payload.finding_metadata.get("grounding"))
        validate_execution_receipt(task, payload)
        validate_reasoning_receipt(task, payload)

        def scope(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if value is not None:
                        if key == "event_id" and value not in allowed_events:
                            raise ValueError("Evidence event is outside assigned scope")
                        if key == "incident_id" and value != task.incident_id:
                            raise ValueError("Evidence incident is outside assigned scope")
                        if key == "task_id" and value != task.task_id:
                            raise ValueError("Evidence task is outside assigned scope")
                        if key == "evidence_ref" and isinstance(value, str) and value.startswith("ev:v1:cp:") and value not in allowed_refs:
                            raise ValueError("Evidence reference is outside assigned scope")
                    scope(value)
            elif isinstance(node, str) and node.startswith("ev:v1:cp:") and node not in allowed_refs:
                raise ValueError("Evidence reference is outside assigned scope")
            elif isinstance(node, list):
                for value in node:
                    scope(value)
        scope(payload.evidence)
        scope(payload.provenance)
        for record in payload.evidence:
            ref = record.get("evidence_ref", "")
            attrs = record.get("attributes", {})
            if ref.startswith("ev:v1:cp:event:"):
                event_id = ref.removeprefix("ev:v1:cp:event:")
                if record["kind"] not in {"EVENT", "RELATED_EVENT", "OBSERVATION"} or attrs.get("event_id", attrs.get("id")) != event_id:
                    raise ValueError("Evidence identity does not match event reference")
            if ref.startswith("ev:v1:cp:incident:"):
                if record["kind"] not in {"INCIDENT", "OBSERVATION"} or attrs.get("incident_id", attrs.get("id")) != task.incident_id:
                    raise ValueError("Evidence identity does not match incident reference")
        event = await EventRepository(db).get_by_id(task.event_id) if task.event_id else None
        source = ("ML" if event.event_type == "ML_ANOMALY" else "DETERMINISTIC"
                  if event.event_type in {"PORT_SCAN", "UDP_SCAN", "SYN_FLOOD"} else "AGENT") if event else "AGENT"
        severity = event.severity if event else None
        if payload.source is not None and payload.source != source:
            raise ValueError("Finding source disagrees with authoritative event")
        if payload.severity is not None and payload.severity != severity:
            raise ValueError("Finding severity disagrees with authoritative event")
    except (ValueError, TypeError, UnicodeError) as exc:
        # This log survives request rollback; never include evidence contents or tokens.
        logger.warning("%s", json.dumps({"event": "finding_integrity_rejected", "actor": actor,
            "task_id": task.task_id, "reason": str(exc)}))
        raise FindingIntegrityError(str(exc)) from exc


def validate_replay(existing, payload, actor):
    """An idempotency key cannot conceal a different evidence revision."""
    stored = {r["evidence_ref"]: r["content_hash"] for r in existing.evidence or []
              if "evidence_ref" in r and "content_hash" in r}
    proposed = {r["evidence_ref"]: r["content_hash"] for r in payload.evidence
                if "evidence_ref" in r and "content_hash" in r}
    if stored != proposed:
        logger.warning("%s", json.dumps({"event": "finding_replay_integrity_conflict", "actor": actor,
                       "task_id": existing.task_id}))
        raise FindingIntegrityError("Replay evidence differs from accepted finding")
