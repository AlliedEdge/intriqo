"""One shared reasoning service; provider output never changes authority."""

from __future__ import annotations

import json
import logging
import random
import threading
import time
import uuid
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from typing import Any

from intriqo_agents.contracts.execution import ExecutionContext, ExecutionStopped
from intriqo_agents.orchestrator.registry import AgentRegistry
from intriqo_agents.reasoning.config import ModelConfig, ModelRegistry, ReasoningSettings
from intriqo_agents.reasoning.context import ContextBuilder, Redactor
from intriqo_agents.reasoning.contracts import (
    ProviderRequest,
    ProviderResponse,
    ReasoningOutput,
    ReasoningReceipt,
    Usage,
    output_schema,
    strict_json,
)
from intriqo_agents.reasoning.prompts import PromptRegistry
from intriqo_agents.reasoning.providers import Provider, ProviderError
from intriqo_agents.reasoning.tools import ReasoningTools
from intriqo_agents.state.result import AgentResult

logger = logging.getLogger("intriqo.reasoning")


class ReasoningMetrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: defaultdict[str, int | float] = defaultdict(int)

    def record(self, receipt: ReasoningReceipt) -> None:
        with self._lock:
            self._counts["requests"] += 1
            self._counts[receipt.status] += 1
            if (receipt.error_category or "").startswith("SCHEMA_"):
                self._counts["schema_rejections"] += 1
            self._counts["duration_seconds"] += receipt.duration_seconds
            self._counts["input_tokens"] += receipt.usage.input_tokens or 0
            self._counts["output_tokens"] += receipt.usage.output_tokens or 0
            self._counts["retries"] += receipt.retry_count
            self._counts["context_utilization_total"] += receipt.context_utilization

    def snapshot(self) -> dict[str, int | float]:
        with self._lock:
            counts = dict(self._counts)
        total = counts.get("requests", 0)
        counts["failure_rate"] = (
            sum(counts.get(k, 0) for k in ("REJECTED", "UNAVAILABLE", "TIMED_OUT", "CANCELLED"))
            / total
            if total
            else 0
        )
        counts["structured_output_rejection_rate"] = (
            counts.get("schema_rejections", 0) / total if total else 0
        )
        return counts


class ReasoningEngine:
    def __init__(
        self,
        agents: AgentRegistry,
        settings: ReasoningSettings,
        providers: dict[str, Provider],
        *,
        prompts: PromptRegistry | None = None,
        redactor: Redactor | None = None,
        jitter: Callable[[], float] = random.random,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.agents = agents
        self.settings = settings
        self.models = ModelRegistry(settings)
        self.providers = dict(providers)
        if not set(providers) <= set(self.models.providers) or any(
            not isinstance(p, Provider) or p.provider_id != key for key, p in providers.items()
        ):
            raise ValueError("Provider registry identity mismatch")
        self.prompts = prompts or PromptRegistry()
        self.redactor = redactor or Redactor()
        self.context_builder = ContextBuilder(self.redactor)
        self.tools = ReasoningTools()
        self.metrics = ReasoningMetrics()
        self._lock = threading.Lock()
        self._failures: Counter[str] = Counter()
        self._open_until: dict[str, float] = {}
        self._requests: dict[str, deque[float]] = {}
        self._jitter = jitter
        self._clock = clock

    def close(self) -> None:
        for provider in self.providers.values():
            provider.close()

    def health(self) -> dict[str, dict[str, str | bool | None]]:
        return {
            key: {
                "state": p.health().state,
                "last_error": p.health().last_error,
                "circuit_open": self._open_until.get(key, 0) > self._clock(),
            }
            for key, p in self.providers.items()
        }

    def _admit(self, model: ModelConfig) -> None:
        now = self._clock()
        with self._lock:
            if self._open_until.get(model.provider, 0) > now:
                raise ProviderError("CIRCUIT_OPEN")
            if model.requests_per_minute is not None:
                entries = self._requests.setdefault(model.name, deque())
                while entries and entries[0] <= now - 60:
                    entries.popleft()
                if len(entries) >= model.requests_per_minute:
                    raise ProviderError("LOCAL_RATE_LIMIT")
                entries.append(now)

    def reason(
        self,
        context: ExecutionContext,
        result: AgentResult,
        session: object,
        *,
        request: str = "Review supplied evidence and explicitly report uncertainty.",
    ) -> ReasoningReceipt:
        started = self._clock()
        values: dict[str, Any] = {
            "request_id": str(uuid.uuid4()),
            "task_id": context.task.task_id,
            "trace_id": context.task.trace_id,
            "agent_id": context.agent.agent_id,
            "status": "UNAVAILABLE",
            "duration_seconds": 0.0,
        }
        stage = "AUTHORIZATION"
        usage = Usage()
        model = None
        try:
            from intriqo_agents.orchestrator.session import ScopedSession

            if (
                not isinstance(session, ScopedSession)
                or session.context is not context
                or not session.lease_verified
            ):
                raise PermissionError("Reasoning requires verified leased execution")
            session.checkpoint()
            registered = self.agents.resolve(context.agent.agent_type, context.task.task_type)
            if registered.identity != context.agent:
                raise PermissionError("Reasoning identity mismatch")
            session.validate_result(result)
            stage = "CONFIGURATION"
            profile, model = self.models.select(context.agent.agent_type, context.agent.agent_id)
            values.update(
                provider=model.provider, model=model.model_id, prompt_version=profile.prompt_version
            )
            if model.provider not in self.providers:
                raise ProviderError("PROVIDER_NOT_CONFIGURED")
            prompt = self.prompts.get(context.agent.agent_type, profile.prompt_version)
            stage = "CONTEXT"
            package = self.context_builder.build(
                context,
                result,
                session.authorized_evidence_refs,
                prompt,
                model.input_budget_bytes,
                request,
            )
            values.update(
                excluded_evidence=package.excluded,
                context_utilization=package.byte_count / model.input_budget_bytes,
            )
            deadline = started + model.timeout_seconds
            stage = "PROVIDER"
            response = None
            for attempt in range(self.settings.max_attempts):
                session.checkpoint()
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise ProviderError("TIMEOUT")
                self._admit(model)
                provider_request = ProviderRequest(
                    request_id=values["request_id"],
                    model=model.model_id,
                    system=package.system,
                    user=package.user,
                    output_schema=output_schema(context.agent.agent_type),
                    max_output_tokens=model.max_output_tokens,
                    timeout_seconds=remaining,
                    temperature=model.temperature,
                )
                try:
                    response = self.providers[model.provider].generate(
                        provider_request, session.checkpoint
                    )
                    if (
                        not isinstance(response, ProviderResponse)
                        or response.model != model.model_id
                    ):
                        raise ProviderError("MODEL_MISMATCH")
                    with self._lock:
                        self._failures[model.provider] = 0
                        self._open_until.pop(model.provider, None)
                    break
                except ProviderError as exc:
                    with self._lock:
                        if exc.retryable or exc.category in {"TIMEOUT", "TRANSPORT_FAILURE"}:
                            self._failures[model.provider] += 1
                            if self._failures[model.provider] >= 3:
                                self._open_until[model.provider] = self._clock() + 30
                    if not exc.retryable or attempt + 1 >= self.settings.max_attempts:
                        raise
                    delay = max(
                        exc.retry_after, min(2.0, 0.1 * 2**attempt) * (0.5 + self._jitter())
                    )
                    if delay >= deadline - self._clock():
                        raise ProviderError("TIMEOUT") from None
                    values["retry_count"] = attempt + 1
                    context.cancellation.wait(delay)
            session.checkpoint()
            if self._clock() > deadline:
                raise ProviderError("TIMEOUT")
            if response is None:
                raise ProviderError("MALFORMED_RESPONSE")
            usage = response.usage
            values["usage"] = usage
            if response.finish != "COMPLETE":
                raise ProviderError(response.finish)
            stage = "SCHEMA"
            raw = strict_json(response.content)
            if self.redactor.contains_secret(raw):
                raise ValueError("Provider returned a sensitive value")
            output = ReasoningOutput.model_validate(raw)
            values["schema_valid"] = True
            stage = "EVIDENCE"
            for claim in output.claims:
                if not set(claim.evidence_refs) <= package.included_refs:
                    raise ValueError("Invented or excluded evidence citation")
                if claim.kind in {"OBSERVED", "DERIVED"} and not claim.evidence_refs:
                    raise ValueError("Factual proposal lacks evidence")
                if claim.kind in {"UNKNOWN", "UNSUPPORTED"} and claim.confidence not in {
                    "LOW",
                    "UNASSESSED",
                }:
                    raise ValueError("Unsupported claim overstates confidence")
            values["evidence_valid"] = True
            stage = "SEMANTIC"
            if (
                package.gaps_present or package.contradictions_present
            ) and output.evidence_sufficiency == "SUFFICIENT":
                raise ValueError("Result erases known evidence limitations")
            if package.gaps_present and not output.missing_evidence:
                raise ValueError("Missing evidence not disclosed")
            if package.contradictions_present and not output.contradictions:
                raise ValueError("Contradictions not disclosed")
            if not package.included_refs and output.evidence_sufficiency != "INSUFFICIENT":
                raise ValueError("No evidence cannot be sufficient")
            if (
                package.gaps_present or package.contradictions_present
            ) and output.uncertainty == "LOW":
                raise ValueError("Uncertainty contradicts known limitations")
            for proposal in output.tool_proposals:
                if "tool_proposals" not in model.capabilities:
                    raise ValueError("Tool proposals are not an enabled model capability")
                self.tools.validate_proposal(proposal, context, session)
            if context.agent.agent_type.value == "RESPONSE":
                from intriqo_agents.response.contracts import ActionRequest
                from intriqo_agents.response.rules import validate_model_actions

                response_record = next(
                    r
                    for r in result.evidence
                    if r.get("attributes", {}).get("schema_version") == "response_report.v1"
                )
                if response_record["evidence_ref"] not in package.included_refs:
                    raise ValueError("Response assessment excluded from model context")
                for action in output.action_requests:
                    ActionRequest.model_validate(action)
                validate_model_actions(
                    output.action_requests, response_record["attributes"], package.included_refs
                )
            elif output.action_requests:
                raise ValueError("Action proposals require response profile")
            values["semantic_valid"] = True
            session.checkpoint()
            values.update(
                output=output,
                status="INCOMPLETE"
                if output.evidence_sufficiency != "SUFFICIENT"
                else "VALIDATED_PROPOSAL",
            )
        except ExecutionStopped as exc:
            values.update(status=exc.status.value, error_category="EXECUTION_" + exc.status.value)
        except ProviderError as exc:
            values.update(
                status="TIMED_OUT" if exc.category == "TIMEOUT" else "UNAVAILABLE",
                error_category=exc.category,
            )
        except PermissionError:
            values.update(status="REJECTED", error_category=stage + "_DENIED")
        except Exception:
            # Never log untrusted provider bodies, validation details or credentials.
            values.update(
                status="REJECTED" if stage in {"SCHEMA", "EVIDENCE", "SEMANTIC"} else "UNAVAILABLE",
                error_category=stage + "_INVALID",
            )
        if (
            model is not None
            and model.location == "hosted"
            and usage.input_tokens is not None
            and usage.output_tokens is not None
            and model.input_cost_per_million is not None
            and model.output_cost_per_million is not None
        ):
            values["estimated_cost_usd"] = (
                usage.input_tokens * model.input_cost_per_million
                + usage.output_tokens * model.output_cost_per_million
            ) / 1000000
        values["duration_seconds"] = max(0.0, self._clock() - started)
        receipt = ReasoningReceipt(**values)
        self.metrics.record(receipt)
        logger.info(
            "%s",
            json.dumps(
                {
                    "event": "reasoning_request",
                    **receipt.model_dump(exclude={"output", "excluded_evidence"}),
                }
            ),
        )
        return receipt
