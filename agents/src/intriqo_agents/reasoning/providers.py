"""Provider adapters; transport credentials and wire details stay here."""

from __future__ import annotations

import copy
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import SecretStr

from intriqo_agents.reasoning.config import ProviderConfig
from intriqo_agents.reasoning.contracts import ProviderRequest, ProviderResponse, Usage, strict_json


class ProviderError(RuntimeError):
    def __init__(self, category: str, *, retryable: bool = False, retry_after: float = 0):
        self.category = category
        self.retryable = retryable
        self.retry_after = max(0.0, min(retry_after, 30.0))
        super().__init__(category)


@dataclass(frozen=True)
class ProviderHealth:
    state: str = "UNKNOWN"
    last_error: str | None = None


class Provider(ABC):
    def __init__(self, provider_id: str):
        self.provider_id = provider_id
        self._health = ProviderHealth()

    @abstractmethod
    def generate(
        self, request: ProviderRequest, checkpoint: Callable[[], None]
    ) -> ProviderResponse:
        """Generate one bounded response. No tools or actions execute here."""

    def health(self) -> ProviderHealth:
        return self._health

    def close(self) -> None:
        pass


class HTTPProvider(Provider):
    def __init__(
        self,
        config: ProviderConfig,
        credential: SecretStr | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
    ):
        super().__init__(config.provider_id)
        self.config = config
        if config.kind == "openai" and (credential is None or not credential.get_secret_value()):
            raise ValueError("Hosted provider credential is missing")
        headers = {"Authorization": "Bearer " + credential.get_secret_value()} if credential else {}
        self._client = httpx.Client(
            base_url=config.base_url.rstrip("/") + "/",
            headers=headers,
            transport=transport,
            trust_env=False,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def _post(
        self, path: str, body: Mapping[str, object], timeout: float, checkpoint: Callable[[], None]
    ) -> dict[str, Any]:
        started = time.monotonic()
        checkpoint()
        try:
            with self._client.stream("POST", path, json=body, timeout=timeout) as response:
                if response.status_code >= 300:
                    code = response.status_code
                    category = (
                        "RATE_LIMIT"
                        if code == 429
                        else "AUTHENTICATION"
                        if code in {401, 403}
                        else "TEMPORARY"
                        if code in {502, 503, 504}
                        else "PROVIDER_REJECTED"
                    )
                    try:
                        retry_after = float(response.headers.get("Retry-After", "0"))
                    except ValueError:
                        retry_after = 0
                    raise ProviderError(
                        category, retryable=code in {429, 502, 503, 504}, retry_after=retry_after
                    )
                chunks = bytearray()
                for chunk in response.iter_bytes():
                    checkpoint()
                    if time.monotonic() - started > timeout:
                        raise ProviderError("TIMEOUT")
                    chunks.extend(chunk)
                    if len(chunks) > 262144:
                        raise ProviderError("RESPONSE_TOO_LARGE")
                checkpoint()
                payload = strict_json(chunks.decode("utf-8"), 262144)
                if not isinstance(payload, dict):
                    raise ValueError("Provider response is not a JSON object")
                return payload
        except (httpx.ConnectError, httpx.ConnectTimeout):
            raise ProviderError("CONNECT_FAILURE", retryable=True) from None
        except httpx.TimeoutException:
            # A read timeout may already have consumed tokens. No automatic replay.
            raise ProviderError("TIMEOUT") from None
        except httpx.HTTPError:
            raise ProviderError("TRANSPORT_FAILURE") from None
        except (ValueError, UnicodeError):
            raise ProviderError("MALFORMED_RESPONSE") from None

    def generate(
        self, request: ProviderRequest, checkpoint: Callable[[], None]
    ) -> ProviderResponse:
        try:
            result = self._generate(request, checkpoint)
            self._health = ProviderHealth("AVAILABLE")
            return result
        except ProviderError as exc:
            self._health = ProviderHealth("UNAVAILABLE", exc.category)
            raise
        except (KeyError, TypeError, ValueError, AttributeError):
            self._health = ProviderHealth("UNAVAILABLE", "MALFORMED_RESPONSE")
            raise ProviderError("MALFORMED_RESPONSE") from None

    @abstractmethod
    def _generate(
        self, request: ProviderRequest, checkpoint: Callable[[], None]
    ) -> ProviderResponse:
        """Translate provider wire response."""


class OllamaProvider(HTTPProvider):
    def __init__(
        self, config: ProviderConfig, *, transport: httpx.BaseTransport | None = None
    ) -> None:
        if config.kind != "ollama":
            raise ValueError("Provider adapter/config mismatch")
        super().__init__(config, transport=transport)

    def _generate(
        self, request: ProviderRequest, checkpoint: Callable[[], None]
    ) -> ProviderResponse:
        options: dict[str, int | float] = {"num_predict": request.max_output_tokens}
        if request.temperature is not None:
            options["temperature"] = request.temperature
        body: dict[str, object] = {
            "model": request.model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.user},
            ],
            "stream": False,
            "format": request.output_schema,
            "options": options,
        }
        response = self._post("api/chat", body, request.timeout_seconds, checkpoint)
        if response.get("model") != request.model:
            raise ProviderError("MODEL_MISMATCH")
        message = response["message"]
        if message.get("tool_calls"):
            raise ProviderError("UNEXPECTED_TOOL_CALL")
        return ProviderResponse(
            model=response["model"],
            content=message["content"],
            finish="COMPLETE"
            if response.get("done") is True and response.get("done_reason") == "stop"
            else "INCOMPLETE",
            usage=Usage(
                input_tokens=response.get("prompt_eval_count"),
                output_tokens=response.get("eval_count"),
            ),
        )


def hosted_schema(schema: dict[str, Any]) -> dict[str, Any]:
    # API schema subset may vary by model. Application validation retains all
    # length/number bounds even when they are removed from the wire schema.
    result = copy.deepcopy(schema)

    def visit(node: object) -> None:
        if isinstance(node, dict):
            for key in (
                "title",
                "minLength",
                "maxLength",
                "maxItems",
                "minItems",
                "minimum",
                "maximum",
            ):
                node.pop(key, None)
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(result)
    return result


class OpenAIProvider(HTTPProvider):
    def __init__(
        self,
        config: ProviderConfig,
        credential: SecretStr,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if config.kind != "openai":
            raise ValueError("Provider adapter/config mismatch")
        super().__init__(config, credential, transport=transport)

    def _generate(
        self, request: ProviderRequest, checkpoint: Callable[[], None]
    ) -> ProviderResponse:
        body: dict[str, object] = {
            "model": request.model,
            "store": False,
            "instructions": request.system,
            "input": [{"role": "user", "content": request.user}],
            "max_output_tokens": request.max_output_tokens,
            "text": {
                "format": {
                    "type": "json_schema",
                    "name": "reasoning_output_v1",
                    "strict": True,
                    "schema": hosted_schema(request.output_schema),
                }
            },
        }
        if request.temperature is not None:
            body["temperature"] = request.temperature
        response = self._post("responses", body, request.timeout_seconds, checkpoint)
        # Pin explicit model snapshots in config; aliases that resolve to another
        # model name fail closed until the operator updates their configuration.
        if response.get("model") != request.model:
            raise ProviderError("MODEL_MISMATCH")
        if response.get("status") != "completed":
            raise ProviderError("INCOMPLETE_RESPONSE")
        texts = []
        for item in response["output"]:
            if item.get("type") == "reasoning":
                continue  # Never store internal reasoning traces.
            if item.get("type") != "message" or item.get("role") != "assistant":
                raise ProviderError("UNEXPECTED_OUTPUT")
            for content in item["content"]:
                if content.get("type") == "refusal":
                    raise ProviderError("REFUSED")
                if content.get("type") != "output_text":
                    raise ProviderError("UNEXPECTED_OUTPUT")
                texts.append(content["text"])
        if len(texts) != 1:
            raise ProviderError("MALFORMED_RESPONSE")
        usage = response.get("usage") or {}
        return ProviderResponse(
            model=response["model"],
            content=texts[0],
            usage=Usage(
                input_tokens=usage.get("input_tokens"), output_tokens=usage.get("output_tokens")
            ),
        )
