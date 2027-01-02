"""Typed intelligence tools using the existing Tool/ToolResult abstraction."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Generic, Literal, TypeVar, overload

from pydantic import Field

from intriqo_agents.contracts.execution import AgentType, ExecutionStopped
from intriqo_agents.reasoning.contracts import Identifier, StrictModel
from intriqo_agents.state.evidence import EvidenceRecord, canonical_json
from intriqo_agents.threat_intel import analysis, indicators
from intriqo_agents.threat_intel.contracts import (
    TI_TOOLS,
    Enrichment,
    Indicator,
    Mapping,
    Observation,
    Quality,
    SourceInfo,
)
from intriqo_agents.tools.base import Tool, ToolResult

if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession
    from intriqo_agents.threat_intel.sources import SourceRegistry

InputModel = TypeVar("InputModel", bound=StrictModel)

logger = logging.getLogger("intriqo.threat_intel.tools")


class NormalizeInput(StrictModel):
    value: str = Field(max_length=1024)
    kind: str | None = None
    refs: list[str] = Field(max_length=16)
    observed_at: str | None = None


class IndicatorOutput(StrictModel):
    indicator: Indicator


class RecordsInput(StrictModel):
    records: list[dict[str, Any]] = Field(max_length=16)


class ExtractionOutput(StrictModel):
    indicators: list[Indicator] = Field(max_length=12)
    gaps: list[str] = Field(max_length=64)


class DedupInput(StrictModel):
    indicators: list[Indicator] = Field(max_length=12)


class LookupInput(StrictModel):
    indicator: Indicator
    source_id: Identifier


class QualityInput(StrictModel):
    observation: Observation
    source: SourceInfo


class QualityOutput(StrictModel):
    quality: Quality


class FreshnessOutput(StrictModel):
    freshness: str


class HistoryInput(StrictModel):
    indicator: Indicator
    records: list[dict[str, Any]] = Field(max_length=16)


class HistoryOutput(StrictModel):
    timestamps: list[str] = Field(max_length=16)


class MappingOutput(StrictModel):
    mappings: list[Mapping] = Field(max_length=4)


class IntelligenceTool(Tool, Generic[InputModel]):
    def __init__(
        self,
        name: str,
        input_model: type[InputModel],
        output_model: type[StrictModel],
        callback: Callable[[InputModel], object],
        session: ScopedSession,
        timeout: float = 5.0,
    ) -> None:
        self._name = name
        self.input_model = input_model
        self.output_model = output_model
        self.callback = callback
        self.session = session
        self.timeout = timeout

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return "Scoped deterministic " + self._name

    @property
    def input_schema(self) -> dict[str, Any]:
        return self.input_model.model_json_schema()

    def _run(self, data: dict[str, Any]) -> ToolResult:
        value = self.input_model.model_validate(data)
        result = self.callback(value)
        output = self.output_model.model_validate(result)
        return ToolResult.ok(output.model_dump(mode="json"))

    def execute(self, input_data: dict[str, Any]) -> ToolResult:
        started = time.monotonic()
        category = None
        try:
            session = self.session
            if (
                session.context.agent.agent_type != AgentType.THREAT_INTEL
                or self.name not in session.context.agent.capability.evidence_tools
                or not session.lease_verified
            ):
                raise PermissionError("Intelligence tool not authorized")
            session.checkpoint()
            canonical_json(input_data)

            def verify(node: object) -> None:
                if (
                    isinstance(node, str)
                    and node.startswith("ev:v1:")
                    and node not in session.authorized_evidence_refs
                ):
                    raise PermissionError("Foreign reference")
                if isinstance(node, dict):
                    for v in node.values():
                        verify(v)
                if isinstance(node, list):
                    for v in node:
                        verify(v)

            verify(input_data)
            result = self._run(input_data)
            session.checkpoint()
            if time.monotonic() - started > self.timeout:
                category = "TOOL_TIMEOUT"
                raise ValueError("Timeout")
            canonical_json(result.data)
            return result
        except (PermissionError, ExecutionStopped):
            category = "SCOPE_OR_EXECUTION_DENIED"
            raise
        except Exception:
            category = category or "INVALID_TOOL_DATA"
            return ToolResult.fail(category)
        finally:
            logger.info(
                "%s",
                json.dumps(
                    {
                        "event": "intelligence_tool",
                        "tool": self.name,
                        "task_id": self.session.context.task.task_id,
                        "trace_id": self.session.context.task.trace_id,
                        "duration_seconds": time.monotonic() - started,
                        "error_category": category,
                    }
                ),
            )


class IntelligenceTools:
    def __init__(
        self,
        session: ScopedSession,
        sources: SourceRegistry,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.session = session
        self.sources = sources
        self.now = now or (lambda: datetime.now(timezone.utc))
        self.calls = 0
        self.registry: dict[str, IntelligenceTool[Any]] = {}

        def register(
            name: str,
            inp: type[InputModel],
            out: type[StrictModel],
            fn: Callable[[InputModel], object],
            timeout: float = 5.0,
        ) -> None:
            if name not in TI_TOOLS or name in self.registry:
                raise ValueError("Invalid tool registration")
            self.registry[name] = IntelligenceTool(name, inp, out, fn, session, timeout)

        def normalize(x: NormalizeInput) -> dict[str, Indicator]:
            return {"indicator": indicators.normalize(x.value, x.kind, x.refs, x.observed_at)}

        def extract(x: RecordsInput) -> dict[str, list[Indicator] | list[str]]:
            items, gaps = indicators.extract([EvidenceRecord.from_dict(r) for r in x.records])
            return {"indicators": items, "gaps": gaps}

        def dedup(x: DedupInput) -> dict[str, list[Indicator] | list[str]]:
            merged: dict[str, Indicator] = {}
            for i in x.indicators:
                prior = merged.get(i.indicator_id)
                merged[i.indicator_id] = (
                    i
                    if prior is None
                    else prior.model_copy(
                        update={"evidence_refs": sorted(set(prior.evidence_refs + i.evidence_refs))}
                    )
                )
            return {"indicators": list(merged.values()), "gaps": []}

        def lookup(x: LookupInput) -> Enrichment:
            return sources.lookup(x.source_id, x.indicator, session)

        def local(x: LookupInput) -> Enrichment:
            if sources.sources[x.source_id].info.source_type != "LOCAL":
                raise ValueError("Not a local source")
            return lookup(x)

        register("ti_validate", NormalizeInput, IndicatorOutput, normalize)
        register("ti_normalize", NormalizeInput, IndicatorOutput, normalize)
        register("ti_extract", RecordsInput, ExtractionOutput, extract)
        register("ti_deduplicate", DedupInput, ExtractionOutput, dedup)
        register("ti_enrich", LookupInput, Enrichment, lookup, 30.0)
        register("ti_local_lookup", LookupInput, Enrichment, local, 30.0)
        register(
            "ti_reliability",
            QualityInput,
            QualityOutput,
            lambda x: {"quality": analysis.quality(x.observation, x.source, self.now())},
        )
        register(
            "ti_freshness",
            QualityInput,
            FreshnessOutput,
            lambda x: {"freshness": analysis.freshness(x.observation, x.source, self.now())},
        )
        register(
            "ti_history",
            HistoryInput,
            HistoryOutput,
            lambda x: {
                "timestamps": analysis.history(
                    x.indicator, [EvidenceRecord.from_dict(r) for r in x.records]
                )
            },
        )
        register(
            "ti_attack",
            RecordsInput,
            MappingOutput,
            lambda x: {
                "mappings": analysis.attack_mappings(
                    [EvidenceRecord.from_dict(r) for r in x.records]
                )
            },
        )

    @overload
    def call(
        self, name: Literal["ti_extract", "ti_deduplicate"], **data: object
    ) -> ExtractionOutput: ...
    @overload
    def call(self, name: Literal["ti_local_lookup", "ti_enrich"], **data: object) -> Enrichment: ...
    @overload
    def call(self, name: Literal["ti_attack"], **data: object) -> MappingOutput: ...
    @overload
    def call(self, name: Literal["ti_reliability"], **data: object) -> QualityOutput: ...
    @overload
    def call(
        self, name: Literal["ti_validate", "ti_normalize"], **data: object
    ) -> IndicatorOutput: ...
    @overload
    def call(self, name: Literal["ti_freshness"], **data: object) -> FreshnessOutput: ...
    @overload
    def call(self, name: Literal["ti_history"], **data: object) -> HistoryOutput: ...
    @overload
    def call(self, name: str, **data: object) -> StrictModel: ...

    def call(self, name: str, **data: object) -> StrictModel:
        if self.calls >= 256:
            raise ValueError("Intelligence tool budget exhausted")
        self.calls += 1
        result = self.registry[name].execute(data)
        if not result.success:
            raise ValueError(result.error)
        return self.registry[name].output_model.model_validate(result.data)
