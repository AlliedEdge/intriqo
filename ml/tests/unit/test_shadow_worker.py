"""Local, synthetic shadow-mode regressions. No qualified accelerator required."""

import hashlib
import io
import json
import sys
import threading
import time
from collections import Counter
from types import SimpleNamespace

import numpy as np
import pytest

from intriqo_ml import ml_worker as worker
from intriqo_ml import shadow_bundle as bundle
from intriqo_ml import shadow_worker as shadow
from intriqo_ml.shadow_backend import Backend, check_cuda, predict
from test_flow_features_v2 import valid_v2


def wire(number=1, **metadata):
    obj = valid_v2()
    obj["metadata"].update(flow_id=str(number), export_reason="idle_expired")
    obj["metadata"].update(metadata)
    return json.dumps(obj).encode() + b"\n"


def test_both_native_versions_and_units():
    raw = wire()
    obj = json.loads(raw)
    v1 = dict(
        schema_version="flow_features.v1",
        metadata=obj["metadata"],
        features=obj["measurements"],
    )
    expected = np.array(
        [
            3,
            3,
            1,
            1 / 3,
            40,
            1 / 3,
            2 / 3,
            0,
            120,
            40,
            40,
            40,
            0,
            1 / 3,
            1 / 3,
            1 / 3,
            1,
            1,
            1,
        ],
        np.float32,
    )
    for data in (raw, json.dumps(v1)):
        _, features = shadow.adapt(data)
        assert features.dtype == np.float32
        np.testing.assert_array_equal(features, expected)
    v1["features"]["packets_per_second"] = 0
    with pytest.raises(ValueError):
        shadow.adapt(json.dumps(v1))
    del obj["measurements"]["ack_count"]
    with pytest.raises(ValueError):
        shadow.adapt(json.dumps(obj))


def test_bounded_order_only_history():
    history = shadow.History()
    history.builder.max_entities = 1
    meta, x = shadow.adapt(wire())
    for i in range(1, 19):
        meta = meta.model_copy(update={"flow_id": str(i)})
        if i == 2:
            net = meta.network
            meta = meta.model_copy(
                update={
                    "network": net.model_copy(
                        update={"src_ip": net.dst_ip, "dst_ip": net.src_ip}
                    )
                }
            )
        window, size = history.observe(meta, i, x * i)
        assert size == min(i, 16)
        assert np.array_equal(window[:size, 1], np.arange(i - size + 1, i + 1) * 3)
        assert not window[size:].any()
    with pytest.raises(ValueError):
        history.observe(meta, 19, x)
    terminal = shadow.adapt(wire(20, export_reason="shutdown_flush"))[0]
    assert history.observe(terminal, 20, x)[1] == 1
    assert history.observe(shadow.adapt(wire(21))[0], 21, x)[1] == 16
    other = valid_v2()["metadata"]["network"]
    other["src_ip"] = "192.0.2.31"
    assert history.observe(shadow.adapt(wire(22, network=other))[0], 22, x)[1] == 1
    assert history.builder.evictions == 1
    assert history.observe(shadow.adapt(wire(23))[0], 23, x)[1] == 1
    session = shadow.adapt(
        wire(23, engine_instance_id="123e4567-e89b-42d3-a456-426614174001")
    )[0]
    assert history.observe(session, 24, x)[1] == 1


def test_threshold_inclusive_and_cuda_required():
    point = np.float32(bundle.THRESHOLD)
    assert float(point) == bundle.THRESHOLD
    column = np.array([np.nextafter(point, np.float32(0)), point], np.float32)

    class Model:
        device = "cuda:0"

        def get_booster(self):
            return self

        def save_config(self):
            return json.dumps(
                dict(learner=dict(generic_param=dict(device=self.device)))
            )

        def predict(self, *args):
            return dict.fromkeys(("rf", "xgb", "l16"), column)

    model = Model()
    model.xgb = model
    result = predict(model, np.zeros((2, 16, 19), np.float32), np.ones(2, np.int64))
    assert [r["decision"] for r in result] == [False, True]
    model.device = "cpu"
    with pytest.raises(RuntimeError):
        check_cuda(model)


def test_artifact_guard(tmp_path):
    item = tmp_path / "model.joblib"
    item.write_bytes(b"original")
    digest = hashlib.sha256(item.read_bytes()).hexdigest()
    assert bundle.verified_bytes(tmp_path, item.name, digest) == b"original"
    item.write_bytes(b"changed")
    with pytest.raises(ValueError):
        bundle.verified_bytes(tmp_path, item.name, digest)
    link = tmp_path / "link"
    link.symlink_to(item)
    with pytest.raises(ValueError):
        bundle.verified_bytes(
            tmp_path, link.name, hashlib.sha256(item.read_bytes()).hexdigest()
        )
    (tmp_path / "manifest.json").write_text("{}")
    with pytest.raises(ValueError):
        bundle.load_bundle(tmp_path, tmp_path)


class Stub:
    process = SimpleNamespace(poll=lambda: None)
    delay = 0
    failure = None

    def start(self):
        pass

    def close(self):
        pass

    def predict(self, window, length):
        time.sleep(self.delay)
        if self.failure:
            raise self.failure
        return dict(scores=dict(rf=0.0, xgb=0.0, l16=0.0), combined=0.0, decision=False)


@pytest.fixture
def session(tmp_path):
    with worker.DecisionLedger(tmp_path / "ledger", 100) as ledger:
        yield shadow.Shadow(Stub(), ledger, None, Counter())


def test_duplicate_gaps_and_capacity(session):
    line = worker.InputLine
    assert session.process(line(1, wire()))["length"] == 1
    assert session.process(line(2, wire()))["reason"] == "duplicate"
    assert session.process(line(3, wire(2)))["length"] == 2
    assert session.process(line(5, wire(3)))["length"] == 1
    assert not session.process(line(6, b"{}"))["valid"]
    assert session.process(line(7, wire(4)))["length"] == 1
    session.ledger.max_entries = 4
    assert session.process(line(8, wire(5)))["reason"] == "ledger_capacity"


@pytest.mark.parametrize("failure", [TimeoutError, EOFError])
def test_abstain_and_recover(session, failure):
    session.backend.failure = failure
    result = session.process(worker.InputLine(1, wire()))
    assert (
        result["decision"] is None and result["combined"] is None and not session.ready
    )
    session.backend.failure = None
    session.retry_at = 0
    recovered = session.process(worker.InputLine(2, wire(2)))
    assert recovered["valid"] and recovered["length"] == 1


@pytest.mark.parametrize(
    "script,reason",
    [("import time; time.sleep(30)", TimeoutError), ("raise SystemExit(1)", EOFError)],
)
def test_supervised_process_cleanup(script, reason):
    backend = Backend(None, None, None, 0.5)
    backend.command = [sys.executable, "-c", script]
    try:
        with pytest.raises(reason):
            backend.start()
        child = backend.process
    finally:
        backend.close()
    assert child.poll() is not None


def test_bounded_queues(session):
    args = SimpleNamespace(queue_capacity=1, follow=False, shutdown_timeout=3)
    session.backend.delay = 0.01
    shadow.pipeline(
        args, io.BytesIO(wire() * 2000), io.StringIO(), session, threading.Event()
    )
    assert session.stats["input_overflow"] > 0
    assert (
        session.stats["received"]
        == session.stats["written"] + session.stats["unwritten"]
    )

    class Slow(io.StringIO):
        def write(self, data):
            time.sleep(0.1)
            return super().write(data)

    session.stats.clear()
    session.previous = 0

    class Paced(io.BytesIO):
        def readline(self, limit):
            time.sleep(0.003)
            return super().readline(limit)

    shadow.pipeline(args, Paced(b"{}\n" * 12), Slow(), session, threading.Event())
    assert session.stats["output_overflow"] > 0
    assert (
        session.stats["unwritten"]
        == session.stats["output_overflow"] + session.stats["input_overflow"]
    )


def test_cli_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("INTRIQO_ML_ENABLED", raising=False)
    args = [
        str(tmp_path / "absent"),
        "--output",
        str(tmp_path / "out"),
        "--ledger",
        str(tmp_path / "ledger"),
    ]
    assert worker.main(args) == 0
    assert worker.main([*args, "--shadow-ensemble"]) != 0
    assert not list(tmp_path.iterdir())


def test_local_only_delivery_and_restart(tmp_path, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("operational detector or transport invoked")

    monkeypatch.setattr(worker, "ControlPlaneTransport", forbidden)
    monkeypatch.setattr(worker, "MLDetector", forbidden)
    monkeypatch.setenv("INTRIQO_ML_ENABLED", "true")
    monkeypatch.setenv("INTRIQO_CONTROL_PLANE_URL", "https://example.invalid")
    monkeypatch.setattr(shadow, "Backend", lambda *args: Stub())
    source = tmp_path / "input" / "flows"
    source.parent.mkdir()
    source.write_bytes(
        wire(1) + wire(2) + wire(3, export_reason="shutdown_flush") + wire(4)
    )
    ledger = tmp_path / "identity.db"
    args = [
        str(source),
        "--shadow-ensemble",
        "--bundle",
        str(tmp_path / "bundle"),
        "--ledger",
        str(ledger),
        "--artifact-root",
        str(tmp_path / "root"),
        "--torch-python",
        sys.executable,
    ]
    for run in range(2):
        out = tmp_path / f"advisory-{run}"
        assert worker.main([*args, "--output", str(out)]) == 0
        observations = list(map(json.loads, out.read_text().splitlines()))
        assert len(observations) == 4
        assert all(
            r["shadow"] and r["role"] == "RESEARCH_ONLY" and "event_type" not in r
            for r in observations
        )
        assert "192.0.2." not in out.read_text()
        if run:
            assert all(
                r["reason"] == "duplicate" and r["decision"] is None
                for r in observations
            )
        else:
            assert [r["length"] for r in observations] == [1, 2, 1, 3]


def test_output_failure_is_counted(session):
    class Broken:
        def write(self, data):
            raise OSError

    args = SimpleNamespace(queue_capacity=2, follow=False, shutdown_timeout=1)
    shadow.pipeline(args, io.BytesIO(wire()), Broken(), session, threading.Event())
    assert session.stats["unwritten"] == session.stats["write_failure"] == 1


def test_microbatch_packs_before_future_and_flush(session):
    seen = []

    def predict_batch(entries):
        seen.extend(entries)
        return [session.backend.predict(*pair) for pair in entries]

    session.backend.predict_batch = predict_batch
    line = worker.InputLine
    entries = [
        line(1, wire(1)),
        line(2, wire(2)),
        line(3, b"{}"),
        line(4, wire(3)),
        line(5, wire(3)),
    ]
    rows = session.process_many([(item, time.monotonic_ns()) for item in entries])
    assert [row["length"] for row in rows] == [1, 2, None, 1, None]
    assert [length for _, length in seen] == [1, 2, 1]
    assert not seen[0][0][1:].any()
    assert rows[2]["decision"] is None and rows[-1]["reason"] == "duplicate"
    assert rows[0]["context_epoch"] != rows[3]["context_epoch"]


def test_batch_failure_has_no_partial_verdict(session):
    session.backend.predict_batch = lambda items: (_ for _ in ()).throw(EOFError())
    rows = session.process_many(
        [(worker.InputLine(i, wire(i)), time.monotonic_ns()) for i in range(1, 5)]
    )
    assert all(r["reason"] == "backend_failure" and r["decision"] is None for r in rows)
    assert not session.ready
    assert not session.history.builder.history


def test_rest_failure_is_bounded_and_accounted(session):
    from intriqo_ml.ml_transport import DeliveryStatus
    from unittest.mock import Mock

    session.delivery = Mock()
    session.delivery.send.return_value = DeliveryStatus.FAILED
    args = SimpleNamespace(queue_capacity=4, follow=False, shutdown_timeout=2)
    shadow.pipeline(
        args, io.BytesIO(wire(1) + wire(2)), None, session, threading.Event()
    )
    assert session.stats["delivery_failed"] == 2
    assert session.stats["unwritten"] == 2
    assert session.stats["written"] == 0


def test_batch_deadline_and_tail_flush(session):
    session.backend.predict_batch = lambda rows: [
        session.backend.predict(*item) for item in rows
    ]
    args = SimpleNamespace(
        queue_capacity=32,
        follow=True,
        shutdown_timeout=2,
        experimental_batch=8,
        batch_wait_ms=12,
    )
    stop = threading.Event()

    class Sink(io.StringIO):
        def flush(self):
            stop.set()
            super().flush()

    sink = Sink()
    start = time.monotonic()
    shadow.pipeline(args, io.BytesIO(wire(1) + wire(2)), sink, session, stop)
    assert time.monotonic() - start < 1.0
    results = list(map(json.loads, sink.getvalue().splitlines()))
    assert len(results) == 2
    assert results[0]["length"] == 1 and results[1]["length"] == 2
    assert results[0]["batch_size"] == 2
    assert session.stats["shutdown_pending"] == 0


def test_diagnostic_failure_does_not_stop_rest(session):
    from unittest.mock import Mock

    from intriqo_ml.ml_transport import DeliveryStatus

    session.delivery = Mock()
    session.delivery.send.return_value = DeliveryStatus.DELIVERED
    diagnostic = Mock()
    diagnostic.write.side_effect = OSError("disk unavailable")
    args = SimpleNamespace(queue_capacity=4, follow=False, shutdown_timeout=2)
    shadow.pipeline(
        args,
        io.BytesIO(wire(1) + wire(2) + wire(1)),
        diagnostic,
        session,
        threading.Event(),
    )
    assert diagnostic.write.call_count == session.stats["diagnostic_failures"] == 1
    assert session.stats["delivery_delivered"] == session.delivery.send.call_count == 2
    assert session.stats["delivery_skipped_duplicate"] == 1
    assert not session.stats["unwritten"]
