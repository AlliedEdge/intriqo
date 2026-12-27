"""Strict Phase 7B receipt. Model pins are independent of the submitted payload."""

import struct
from typing import Annotated, Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

MANIFEST = "2e94c138ba9ef337431a5d984e0d9b900013c28050d4cd664914303bc4083e1a"
THRESHOLD = 0.38190826773643494
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Run = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
Score = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
Duration = Annotated[float, Field(ge=0, le=86400000, allow_inf_nan=False)]


class WorkerHealth(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    run_id: Run
    state: Literal["READY", "UNAVAILABLE", "STOPPED", "DEGRADED"]
    delivery_failures: int = Field(ge=0, le=2**63 - 1)
    drops: int = Field(ge=0, le=2**63 - 1)


def f32(x):
    return struct.unpack("<f", struct.pack("<f", x))[0]


class Classification(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    version: Literal["intriqo.shadow.v1"] = Field(alias="schema")
    role: Literal["RESEARCH_ONLY"]
    shadow: StrictBool
    ordinal: int = Field(ge=1, le=2**63 - 1)
    observation_id: Digest
    run_id: Run
    feature_contract: Literal["F1-no-IAT.v1"]
    context_epoch: int = Field(ge=1, le=2**63 - 1)
    manifest_sha256: Literal[MANIFEST]
    candidate: Literal["A"]
    budget: Literal["0.001"]
    threshold: float
    backend: Literal["rf_cpu+xgb_cuda+lstm_l16_cuda"]
    scores: dict[str, Score] | None
    combined: Score | None
    decision: StrictBool | None
    length: int | None = Field(ge=1, le=16)
    cold_start: StrictBool | None
    valid: StrictBool
    reason: (
        Literal[
            "invalid_input",
            "input_partial",
            "shutdown_partial",
            "ledger_capacity",
            "inference_timeout",
            "backend_failure",
            "backend_unavailable",
            "startup_timeout",
            "backend_exit",
            "heartbeat_failure",
            "unavailable",
        ]
        | None
    )
    processing_ms: Duration
    inference_ms: Duration | None
    queue_ms: Duration
    batch_size: int = Field(ge=0, le=512)

    @model_validator(mode="after")
    def coherent(self):
        if not self.shadow or self.threshold != THRESHOLD:
            raise ValueError("shadow and frozen point required")
        if self.cold_start != (None if self.length is None else self.length < 16):
            raise ValueError("invalid temporal provenance")
        if self.valid:
            if (
                self.reason
                or self.length is None
                or not self.batch_size
                or self.inference_ms is None
            ):
                raise ValueError("missing inference provenance")
            if not self.scores or self.scores.keys() != {"rf", "xgb", "l16"}:
                raise ValueError("constituent mismatch")
            values = [self.scores[k] for k in ("rf", "xgb", "l16")]
            if any(f32(x) != x for x in values):
                raise ValueError("float32 required")
            combined = f32(sum(values) / 3)
            if self.combined != combined or self.decision != (combined >= THRESHOLD):
                raise ValueError("inconsistent frozen decision")
        elif self.reason in {
            "invalid_input",
            "input_partial",
            "shutdown_partial",
            "ledger_capacity",
        } and (self.length is not None or self.inference_ms is not None):
            raise ValueError("Invalid inputs cannot have inference context")
        elif not self.reason or any(
            x is not None for x in (self.scores, self.combined, self.decision)
        ):
            raise ValueError("abstentions require reason and null outputs")
        return self


def validate_classification(event):
    row = Classification.model_validate(event.details)
    expected = str(uuid5(NAMESPACE_URL, "intriqo:ML_CLASSIFICATION:" + row.observation_id))
    if (
        event.event_id != expected
        or event.event_type != "ML_CLASSIFICATION"
        or event.severity != "LOW"
        or event.source_address != "withheld"
        or event.destination_address != "withheld"
        or event.description != "Shadow classification"
        or event.timestamp.tzinfo is None
    ):
        raise ValueError("invalid advisory envelope")
