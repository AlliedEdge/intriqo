"""Validate locally before provider access; the CP separately recomputes at persistence."""

from datetime import datetime, timedelta, timezone

from intriqo_agents.contracts.execution import ExecutionContext
from intriqo_agents.response.contracts import Report
from intriqo_agents.response.rules import PREFIX, REPORT_PREFIX, build_report, time
from intriqo_agents.state.result import AgentResult


def validate_result(result: AgentResult, context: ExecutionContext) -> None:
    records = list(result.evidence)
    reports = [
        r for r in records if r.get("attributes", {}).get("schema_version") == "response_report.v1"
    ]
    if not reports and "response" not in result.metadata:
        return
    if context.agent.agent_type.value != "RESPONSE" or len(reports) != 1:
        raise ValueError("Response specialist report required")
    report = Report.model_validate(reports[0]["attributes"]).model_dump(mode="json")
    incident = next(
        r["attributes"]
        for r in records
        if r["evidence_ref"] == "ev:v1:cp:incident:" + context.task.incident_id
    )
    events = [r for r in records if r["evidence_ref"].startswith("ev:v1:cp:event:")]
    projections = [r for r in records if r["evidence_ref"].startswith(PREFIX)]
    now = datetime.now(timezone.utc)
    created = time(report["created_at"])
    if created > now + timedelta(seconds=5) or created + timedelta(hours=1) <= now:
        raise ValueError("Expired or future response proposal")
    if report != build_report(
        context.task.task_id,
        incident,
        events,
        projections,
        report["created_at"],
        report["reasoning_mode"],
        report["context_gaps"],
        catalogue_version=report["catalogue_version"],
    ):
        raise ValueError("Response differs from deterministic restrictions")
    if not reports[0]["evidence_ref"].startswith(REPORT_PREFIX):
        raise ValueError("Response namespace mismatch")
