"""Operator-owned configuration. Evidence cannot select providers or models."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import Field, model_validator

from intriqo_agents.contracts.execution import AgentType
from intriqo_agents.reasoning.contracts import Identifier, StrictModel, strict_json

Capability = Literal["structured_json", "evidence_reasoning", "tool_proposals", "temperature"]


class ProviderConfig(StrictModel):
    provider_id: Identifier
    kind: Literal["ollama", "openai"]
    base_url: str
    credential_env: Literal["INTRIQO_LLM_OPENAI_API_KEY"] | None = None

    @model_validator(mode="after")
    def endpoint(self) -> ProviderConfig:
        url = urlsplit(self.base_url)
        if url.username or url.password or url.query or url.fragment:
            raise ValueError("Provider URL cannot include credentials, query or fragment")
        if self.kind == "ollama":
            if (
                url.scheme != "http"
                or url.hostname not in {"127.0.0.1", "::1", "localhost"}
                or url.path not in {"", "/"}
                or self.credential_env is not None
            ):
                raise ValueError("Ollama must use a loopback HTTP endpoint without credentials")
        elif (
            self.base_url.rstrip("/") != "https://api.openai.com/v1"
            or self.credential_env != "INTRIQO_LLM_OPENAI_API_KEY"
        ):
            raise ValueError("Hosted credentials are bound to the official HTTPS endpoint")
        return self


class ModelConfig(StrictModel):
    name: Identifier
    provider: Identifier
    model_id: Annotated[str, Field(min_length=1, max_length=256)]
    capabilities: tuple[Capability, ...] = ()
    structured_modes: tuple[Literal["json_schema"], ...] = ()
    context_window_tokens: Annotated[int, Field(ge=1024, le=2000000)] | None = None
    max_output_tokens: Annotated[int, Field(ge=128, le=32768)] = 2048
    input_budget_bytes: Annotated[int, Field(ge=1024, le=131072)] = 16384
    timeout_seconds: Annotated[float, Field(gt=0, le=300)] = 30.0
    requests_per_minute: Annotated[int, Field(ge=1, le=10000)] | None = None
    location: Literal["local", "hosted"]
    enabled: bool = False
    temperature: Annotated[float, Field(ge=0, le=2)] | None = None
    input_cost_per_million: (
        Annotated[float, Field(ge=0, le=1000000, allow_inf_nan=False)] | None
    ) = None
    output_cost_per_million: (
        Annotated[float, Field(ge=0, le=1000000, allow_inf_nan=False)] | None
    ) = None

    @model_validator(mode="after")
    def capabilities_known(self) -> ModelConfig:
        if self.temperature is not None and "temperature" not in self.capabilities:
            raise ValueError("Temperature support must be explicitly configured")
        if len(set(self.capabilities)) != len(self.capabilities):
            raise ValueError("Duplicate capability")
        if (
            self.context_window_tokens is not None
            and self.input_budget_bytes + self.max_output_tokens + 1024 > self.context_window_tokens
        ):
            raise ValueError("Input/output budgets exceed configured context window")
        return self


class ReasoningProfile(StrictModel):
    agent_type: Literal["INVESTIGATION", "THREAT_INTEL", "CORRELATION", "RESPONSE"]
    agent_ids: tuple[Identifier, ...] = ()
    models: tuple[Identifier, ...] = ()
    prompt_version: Identifier = "1.0.0"
    enabled: bool = False
    allow_hosted: bool = False
    required_capabilities: tuple[Capability, ...] = ("structured_json", "evidence_reasoning")

    @model_validator(mode="after")
    def minimum(self) -> ReasoningProfile:
        if not {"structured_json", "evidence_reasoning"} <= set(self.required_capabilities):
            raise ValueError("Profiles cannot weaken minimum validation requirements")
        return self


class ReasoningSettings(StrictModel):
    schema_version: Literal["reasoning_config.v1"] = "reasoning_config.v1"
    providers: tuple[ProviderConfig, ...] = ()
    models: tuple[ModelConfig, ...] = ()
    profiles: tuple[ReasoningProfile, ...] = ()
    max_attempts: Annotated[int, Field(ge=1, le=3)] = 2

    @classmethod
    def load(cls, path: str) -> ReasoningSettings:
        raw = Path(path).read_bytes()
        strict_json(raw.decode(), 65536)
        # JSON-mode supports immutable tuple fields while remaining type-strict.
        return cls.model_validate_json(raw)


class ModelRegistry:
    def __init__(self, settings: ReasoningSettings):
        self.providers = {p.provider_id: p for p in settings.providers}
        self.models = {m.name: m for m in settings.models}
        self.profiles = {p.agent_type: p for p in settings.profiles}
        if (
            len(self.providers) != len(settings.providers)
            or len(self.models) != len(settings.models)
            or len(self.profiles) != len(settings.profiles)
        ):
            raise ValueError("Duplicate configuration entry")
        for model in self.models.values():
            provider = self.providers.get(model.provider)
            if provider is None or (provider.kind == "ollama") != (model.location == "local"):
                raise ValueError("Model/provider classification mismatch")
        for profile in self.profiles.values():
            if any(name not in self.models for name in profile.models):
                raise ValueError("Unknown profile model")

    def select(self, agent_type: AgentType, agent_id: str) -> tuple[ReasoningProfile, ModelConfig]:
        profile = self.profiles.get(agent_type.value)
        if profile is None or not profile.enabled or agent_id not in profile.agent_ids:
            raise PermissionError("Agent reasoning is not enrolled")
        for name in profile.models:
            model = self.models[name]
            if (
                model.enabled
                and model.context_window_tokens is not None
                and set(profile.required_capabilities) <= set(model.capabilities)
                and "json_schema" in model.structured_modes
                and (model.location == "local" or profile.allow_hosted)
            ):
                return profile, model
        raise LookupError("No model meets explicit profile requirements")


def default_profiles() -> tuple[ReasoningProfile, ...]:
    return tuple(ReasoningProfile(agent_type=kind.value) for kind in AgentType)
