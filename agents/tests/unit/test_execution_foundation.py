"""Execution boundaries with explicit deterministic test implementations."""

import copy
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from intriqo_agents.contracts.execution import (
    TOOLS,
    AgentIdentity,
    AgentType,
    Capability,
    ExecutionContext,
    ExecutionStatus,
    ExecutionTask,
    ResultEnvelope,
)
from intriqo_agents.control_plane.client import ControlPlaneError
from intriqo_agents.orchestrator.adapters import RegisteredAgent
from intriqo_agents.orchestrator.lifecycle import ExecutionLifecycle, Lifecycle
from intriqo_agents.orchestrator.orchestrator import AgentOrchestrator
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.orchestrator.session import ScopedSession
from intriqo_agents.state.result import AgentResult


def task_payload(task_id="task-1", kind="INVESTIGATION", **changes):
    now = datetime.now(timezone.utc)
    return {
        "task_id": task_id,
        "task_type": kind,
        "event_id": "event-1",
        "incident_id": "incident-1",
        "description": "Investigate",
        "priority": "HIGH",
        "status": "IN_PROGRESS",
        "context": {},
        "created_at": now.isoformat(),
        "claim_expires_at": (now + timedelta(seconds=60)).isoformat(),
        **changes,
    }


class Client:
    def __init__(self, tasks=None):
        self.tasks = tasks or {"task-1": task_payload()}
        self.findings = {}
        self.calls = []
        self.lose_ack = False
        self.renewal_error = False

    def get_task(self, task_id):
        self.calls.append(("get_task", task_id))
        return copy.deepcopy(self.tasks[task_id])

    def renew_task_lease(self, task_id, token):
        self.calls.append(("renew", task_id))
        if self.renewal_error or token != "proof":
            raise ControlPlaneError("denied", status_code=409)
        return {**self.tasks[task_id], "claim_token": token}

    def list_findings(self, task_id):
        return copy.deepcopy(self.findings.get(task_id, []))

    def submit_finding(self, body, token):
        assert token == "proof"
        self.calls.append(("submit", body["task_id"]))
        assert not self.findings.get(body["task_id"])
        self.findings[body["task_id"]] = [copy.deepcopy(body)]
        self.tasks[body["task_id"]]["status"] = (
            "FAILED" if body["status"] == "FAILED" else "COMPLETED"
        )
        if self.lose_ack:
            raise ControlPlaneError("ack lost")
        return copy.deepcopy(body)

    def update_task_status(self, task_id, status, token):
        assert token == "proof"
        return {"task_id": task_id, "status": status}

    def get_event(self, event_id):
        self.calls.append(("event", event_id))
        return {"event_id": event_id}

    def get_incident(self, incident_id):
        return {"incident_id": incident_id, "linked_event_ids": ["event-1", "event-2"]}


class TestImplementation(RegisteredAgent):
    __test__ = False

    def __init__(self, kind=AgentType.INVESTIGATION, callback=None):
        self._identity = AgentIdentity(
            "test-" + kind.value, kind, "1.0.0", Capability((kind,), TOOLS)
        )
        self.callback = callback
        self.calls = 0

    @property
    def identity(self):
        return self._identity

    def run(self, context, tools):
        self.calls += 1
        if self.callback:
            return self.callback(context, tools)
        return AgentResult.success(
            context.task.task_id, self.identity.agent_id, ["Assessed"], [], 1.0
        )


def runner(callback=None, client=None):
    agent = TestImplementation(callback=callback)
    client = client or Client()
    return AgentOrchestrator(AgentRegistry([agent]), client), agent, client


def test_registration_types_duplicates_and_availability():
    registry = AgentRegistry()
    for kind in AgentType:
        agent = TestImplementation(kind)
        registry.register(agent)
        assert registry.resolve(kind, kind) is agent
        with pytest.raises(ValueError):
            registry.register(agent)
    assert len(registry.identities()) == 4
    registry.set_available("test-RESPONSE", False)
    with pytest.raises(LookupError):
        registry.resolve(AgentType.RESPONSE, AgentType.RESPONSE)
    assert registry.identities()[-1].available is False
    with pytest.raises(LookupError):
        AgentRegistry().resolve(AgentType.RESPONSE, AgentType.RESPONSE)


@pytest.mark.parametrize(
    "changes",
    [
        {"agent_id": "bad/identity"},
        {"agent_type": "INVESTIGATION"},
        {"implementation_version": "latest"},
        {"permission_profile": "admin"},
        {"available": 1},
        {"schema_version": "v9"},
    ],
)
def test_invalid_identity(changes):
    with pytest.raises(ValueError):
        replace(TestImplementation().identity, **changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"evidence_tools": frozenset({"shell"})},
        {"requires_llm": True},
        {"task_types": ("INVESTIGATION",)},
        {"input_schema": "unknown"},
        {"output_schema": "unknown"},
    ],
)
def test_invalid_capability(changes):
    with pytest.raises(ValueError):
        replace(TestImplementation().identity.capability, **changes)


@pytest.mark.parametrize(
    "changes",
    [
        {"task_type": "SHELL"},
        {"event_id": None},
        {"priority": "ROOT"},
        {"status": "RUNNING"},
        {"created_at": "2026-01-01"},
        {"context": {"execution": {"shell": "x"}}},
        {"context": {"execution": {"schema_version": "future"}}},
        {"context": {"execution": {"prerequisites": ["task-1"]}}},
    ],
)
def test_malformed_task_not_executed(changes):
    cp = Client({"task-1": task_payload(**changes)})
    orch, agent, _ = runner(client=cp)
    assert orch.execute_task("task-1", "proof").status == "FAILED"
    assert agent.calls == 0
    assert not cp.findings


def test_expired_lease_and_invalid_proof():
    orch, agent, cp = runner()
    cp.tasks["task-1"]["claim_expires_at"] = "2020-01-01T00:00:00Z"
    assert orch.execute_task("task-1", "proof").status == "FAILED"
    assert agent.calls == 0
    cp.tasks["task-1"] = task_payload()
    assert orch.execute_task("task-1", "wrong").status == "FAILED"
    assert agent.calls == 0 and not cp.findings


def test_success_partial_replay_and_metrics():
    orch, agent, cp = runner(
        lambda c, t: AgentResult(c.task.task_id, c.agent.agent_id, "INCONCLUSIVE")
    )
    first = orch.execute_task("task-1", "proof")
    assert first.status == "INCONCLUSIVE"
    assert first.metadata["execution"]["status"] == "PARTIAL_SUCCESS"
    replay = orch.execute_task("task-1", "proof")
    assert replay.status == "INCONCLUSIVE" and replay.metadata["idempotent_replay"]
    assert agent.calls == 1 and len(cp.findings["task-1"]) == 1
    assert orch.metrics.snapshot()["partial_success_rate"] == 1.0


@pytest.mark.parametrize("cancel", [False, True])
def test_deadline_and_cancellation(cancel):
    orch, agent, cp = runner()
    stop = threading.Event()
    if cancel:
        stop.set()
    else:
        cp.tasks["task-1"]["context"] = {"execution": {"deadline": "2020-01-01T00:00:00Z"}}
    result = orch.execute_task("task-1", "proof", cancellation=stop)
    expected = "CANCELLED" if cancel else "TIMED_OUT"
    assert result.metadata["execution_status"] == expected
    assert agent.calls == 0
    assert cp.findings["task-1"][0]["finding_metadata"]["execution"]["status"] == expected


def test_cancel_during_agent_blocks_success_and_persists_failure():
    stop = threading.Event()

    def execute(c, t):
        stop.set()
        return AgentResult.success(c.task.task_id, c.agent.agent_id, [], [], 1.0)

    orch, _, cp = runner(execute)
    result = orch.execute_task("task-1", "proof", cancellation=stop)
    assert result.metadata["execution_status"] == "CANCELLED"
    assert cp.findings["task-1"][0]["status"] == "FAILED"


@pytest.mark.parametrize(
    "callback",
    [
        lambda c, t: {},
        lambda c, t: AgentResult.success("foreign", c.agent.agent_id, [], [], 1),
        lambda c, t: AgentResult.success(c.task.task_id, "imposter", [], [], 1),
    ],
)
def test_malformed_agent_result(callback):
    orch, _, cp = runner(callback)
    result = orch.execute_task("task-1", "proof")
    assert result.status == "FAILED"
    assert cp.findings["task-1"][0]["error"]["message"] == "INVALID_RESULT"


def test_agent_exception_redacts_secret(caplog):
    def execute(c, t):
        raise RuntimeError("secret-credential")

    orch, _, cp = runner(execute)
    result = orch.execute_task("task-1", "proof")
    assert result.error["message"] == "AGENT_EXCEPTION"
    assert "secret-credential" not in caplog.text + str(result.to_dict()) + str(cp.findings)


def test_scoped_tools_and_capabilities():
    agent = TestImplementation()
    context = ExecutionContext(
        ExecutionTask.from_control_plane(task_payload()), agent.identity, threading.Event()
    )
    cp = Client()
    session = ScopedSession(cp, "proof", context)
    for operation in (
        lambda: session.get_task("foreign"),
        lambda: session.get_event("foreign"),
        lambda: session.get_incident("foreign"),
        lambda: session.list_findings("foreign"),
    ):
        with pytest.raises(PermissionError):
            operation()
    assert not hasattr(session, "token") and not hasattr(session, "_request")
    session.get_incident("incident-1")
    assert session.get_event("event-2")["event_id"] == "event-2"
    restricted = replace(
        agent.identity, capability=Capability((AgentType.INVESTIGATION,), frozenset())
    )
    with pytest.raises(PermissionError):
        ScopedSession(cp, "proof", replace(context, agent=restricted)).get_event("event-1")


def test_lost_acknowledgement_reconciled_once():
    cp = Client()
    cp.lose_ack = True
    orch, agent, _ = runner(client=cp)
    assert orch.execute_task("task-1", "proof").status == "SUCCESS"
    assert agent.calls == 1
    assert len([c for c in cp.calls if c[0] == "submit"]) == 1
    assert orch.metrics.snapshot()["retries"] == 1


def test_read_retry_bounded():
    cp = Client()
    original = cp.get_task
    attempts = []

    def flaky(task):
        attempts.append(task)
        if len(attempts) == 1:
            raise ControlPlaneError("temporary", status_code=503)
        return original(task)

    cp.get_task = flaky
    orch, agent, _ = runner(client=cp)
    assert orch.execute_task("task-1", "proof").status == "SUCCESS"
    assert agent.calls == 1 and len(attempts) == 2
    assert orch.metrics.snapshot()["retries"] == 1


def test_duplicate_dispatch_is_process_wide():
    entered, release = threading.Event(), threading.Event()

    def execute(c, t):
        entered.set()
        assert release.wait(2)
        return AgentResult.success(c.task.task_id, c.agent.agent_id, [], [], 1)

    orch, agent, cp = runner(execute)
    worker = threading.Thread(target=orch.execute_task, args=("task-1", "proof"))
    worker.start()
    assert entered.wait(2)
    try:
        result = AgentOrchestrator(AgentRegistry([TestImplementation()]), cp).execute_task(
            "task-1", "proof"
        )
        assert "Duplicate" in result.error["message"]
    finally:
        release.set()
        worker.join(2)
    assert agent.calls == 1


def test_lost_heartbeat_blocks_finding():
    def execute(c, t):
        t.heartbeat._unsafe.set()
        return AgentResult.success(c.task.task_id, c.agent.agent_id, [], [], 1)

    orch, _, cp = runner(execute)
    result = orch.execute_task("task-1", "proof")
    assert result.metadata["lease_unsafe"] and not cp.findings


def test_real_heartbeat_renewal_and_loss():
    cp = Client()
    context = ExecutionContext(
        ExecutionTask.from_control_plane(task_payload()),
        TestImplementation().identity,
        threading.Event(),
    )
    session = ScopedSession(cp, "proof", context, heartbeat_interval=0.01)
    session.heartbeat.start()
    try:
        deadline = time.monotonic() + 1
        while not cp.calls and time.monotonic() < deadline:
            time.sleep(0.005)
        assert ("renew", "task-1") in cp.calls
        cp.renewal_error = True
        while not session.heartbeat.unsafe and time.monotonic() < deadline:
            time.sleep(0.005)
        assert session.heartbeat.unsafe and session.renewal_failures == 1
        with pytest.raises(PermissionError):
            session.get_event("event-1")
    finally:
        session.close()


def test_batch_multiple_agents_and_dependency_routing():
    cp = Client(
        {
            "task-1": task_payload(context={"execution": {"trace_id": "workflow"}}),
            "task-2": task_payload(
                "task-2",
                "CORRELATION",
                context={"execution": {"trace_id": "workflow", "prerequisites": ["task-1"]}},
            ),
        }
    )
    investigator = TestImplementation()

    def downstream(c, t):
        assert c.upstream[0].task_id == "task-1"
        assert c.upstream[0].findings == ("Assessed",)
        return AgentResult.success(c.task.task_id, c.agent.agent_id, [], [], 1)

    correlation = TestImplementation(AgentType.CORRELATION, downstream)
    orch = AgentOrchestrator(AgentRegistry([investigator, correlation]), cp)
    results = orch.execute_tasks([("task-1", "proof"), ("task-2", "proof")])
    assert [r.status for r in results.values()] == ["SUCCESS", "SUCCESS"]
    assert correlation.calls == 1


def test_failed_prerequisite_stops_downstream_but_independent_runs():
    cp = Client(
        {
            "task-1": task_payload(),
            "task-2": task_payload("task-2", context={"execution": {"prerequisites": ["task-1"]}}),
            "task-3": task_payload("task-3"),
        }
    )

    def execute(c, t):
        return AgentResult(
            c.task.task_id,
            c.agent.agent_id,
            "INCONCLUSIVE" if c.task.task_id == "task-1" else "SUCCESS",
        )

    orch, agent, _ = runner(execute, cp)
    result = orch.execute_tasks([(key, "proof") for key in cp.tasks])
    assert result["task-2"].status == "FAILED"
    assert result["task-3"].status == "SUCCESS"
    assert agent.calls == 2 and "task-2" not in cp.findings
    with pytest.raises(ValueError):
        orch.execute_tasks([("task-1", "proof"), ("task-1", "proof")])


def test_upstream_cross_scope_rejected():
    identity = TestImplementation().identity
    task = ExecutionTask.from_control_plane(
        task_payload(
            "task-2", context={"execution": {"trace_id": "shared", "prerequisites": ["task-1"]}}
        )
    )
    result = ResultEnvelope(
        "task-1",
        identity,
        ExecutionStatus.SUCCESS,
        (),
        ("ev:v1:cp:event:foreign",),
        (),
        (),
        0.1,
        "shared",
    )
    with pytest.raises(ValueError):
        ExecutionContext(task, identity, threading.Event(), (result,))


def test_lifecycle_terminal_cannot_restart():
    lifecycle = ExecutionLifecycle()
    lifecycle.transition(Lifecycle.CLAIMED)
    lifecycle.transition(Lifecycle.RUNNING)
    lifecycle.transition(Lifecycle.PARTIALLY_COMPLETED)
    with pytest.raises(ValueError):
        lifecycle.transition(Lifecycle.RUNNING)


def test_unavailable_agent_and_unregistered_type_do_not_run():
    orch, agent, cp = runner()
    orch.registry.set_available(agent.identity.agent_id, False)
    assert orch.execute_task("task-1", "proof").status == "FAILED"
    cp.tasks["task-1"]["task_type"] = "RESPONSE"
    assert orch.execute_task("task-1", "proof").status == "FAILED"
    assert agent.calls == 0 and not cp.findings


def test_unknown_submission_outcome_is_not_overwritten():
    cp = Client()
    writes = []

    def submit(body, token):
        writes.append(body)
        raise ControlPlaneError("unavailable", status_code=503)

    def reconcile(task):
        raise ControlPlaneError("still unavailable", status_code=503)

    cp.submit_finding = submit
    cp.list_findings = reconcile
    orch, agent, _ = runner(client=cp)
    result = orch.execute_task("task-1", "proof")
    assert result.status == "FAILED"
    assert result.metadata["execution_status"] == "FAILED"
    assert result.metadata["execution"] is None
    assert result.error["message"] == "SUBMISSION_UNCERTAIN"
    assert len(writes) == 1 and agent.calls == 1
    assert orch.metrics.snapshot()["failure_rate"] == 1.0


def test_read_failure_retry_limit():
    cp = Client()
    calls = []

    def unavailable(task):
        calls.append(task)
        raise ControlPlaneError("unavailable", status_code=503)

    cp.get_task = unavailable
    orch, agent, _ = runner(client=cp)
    assert orch.execute_task("task-1", "proof").status == "FAILED"
    assert len(calls) == 2 and agent.calls == 0


def test_invalid_deadline_is_not_treated_as_absent():
    with pytest.raises(ValueError):
        ExecutionTask.from_control_plane(task_payload(context={"execution": {"deadline": ""}}))


@pytest.mark.parametrize(
    "changes",
    [
        {"duration_seconds": float("nan")},
        {"status": "SUCCESS"},
        {"evidence_refs": ("foreign",)},
        {"schema_version": "v9"},
    ],
)
def test_result_contract_is_strict(changes):
    envelope = ResultEnvelope(
        "task-1",
        TestImplementation().identity,
        ExecutionStatus.SUCCESS,
        (),
        (),
        (),
        (),
        1.0,
        "trace-1",
    )
    with pytest.raises(ValueError):
        replace(envelope, **changes)


def test_failure_receipt_replay_preserves_timeout_metrics():
    orch, _, cp = runner()
    cp.tasks["task-1"]["context"] = {"execution": {"deadline": "2020-01-01T00:00:00Z"}}
    orch.execute_task("task-1", "proof")
    replay = orch.execute_task("task-1", "proof")
    assert replay.metadata["execution"]["status"] == "TIMED_OUT"
    assert orch.metrics.snapshot()["timed_out_rate"] == 1.0


def test_investigator_heartbeat_configuration_preserved(monkeypatch):
    from intriqo_agents.investigation.agent import InvestigationAgent

    registry = AgentRegistry([InvestigationAgent(heartbeat_interval=0.03)])
    adapter = registry.resolve(AgentType.INVESTIGATION, AgentType.INVESTIGATION)
    task = ExecutionTask.from_control_plane(task_payload())
    assert adapter.heartbeat_interval(task) == 0.03
    monkeypatch.setenv("INTRIQO_AGENT_HEARTBEAT_SECONDS", "0.02")
    registry = AgentRegistry([InvestigationAgent()])
    assert (
        registry.resolve(AgentType.INVESTIGATION, AgentType.INVESTIGATION).heartbeat_interval(task)
        == 0.02
    )


@pytest.mark.parametrize("field", ["created_at", "deadline", "claim_expires_at"])
def test_direct_task_construction_preserves_datetime_invariant(field):
    task = ExecutionTask.from_control_plane(task_payload())
    with pytest.raises(ValueError):
        replace(task, **{field: "2026-12-03T00:00:00Z"})


def test_distinct_identity_cannot_create_ambiguous_route():
    first = TestImplementation()
    second = TestImplementation()
    second._identity = replace(second.identity, agent_id="different-id")
    registry = AgentRegistry([first])
    with pytest.raises(ValueError):
        registry.register(second)
