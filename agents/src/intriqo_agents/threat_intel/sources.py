"""Explicit sources, bounded local feed adapter and process-local enrichment controls."""

from __future__ import annotations

import hashlib
import threading
import time
from abc import ABC, abstractmethod
from collections import OrderedDict, deque
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from intriqo_agents.contracts.execution import ExecutionStopped
from intriqo_agents.reasoning.context import Redactor
from intriqo_agents.reasoning.contracts import strict_json
from intriqo_agents.threat_intel.contracts import (
    Enrichment,
    EnrichmentStatus,
    Indicator,
    Kind,
    Observation,
    SourceInfo,
)
from intriqo_agents.threat_intel.indicators import normalize

if TYPE_CHECKING:
    from intriqo_agents.orchestrator.session import ScopedSession


class SourceError(RuntimeError):
    def __init__(self, category: str = "UNAVAILABLE", retryable: bool = False) -> None:
        super().__init__(category)
        self.category = category
        self.retryable = retryable


class IntelligenceSource(ABC):
    def __init__(self, info: SourceInfo) -> None:
        self.info = info

    @abstractmethod
    def lookup(
        self, indicator: Indicator, checkpoint: Callable[[], None], timeout_seconds: float
    ) -> list[Observation]:
        """Return bounded observations for this exact indicator; never follow its URL."""


class UnavailableSource(IntelligenceSource):
    def lookup(
        self, indicator: Indicator, checkpoint: Callable[[], None], timeout_seconds: float
    ) -> list[Observation]:
        checkpoint()
        raise SourceError("UNAVAILABLE")


class LocalFeed(IntelligenceSource):
    """Immutable operator snapshot; reload by restarting the worker."""

    def __init__(self, info: SourceInfo, path: Path | str, expected_sha256: str) -> None:
        if info.source_type != "LOCAL" or info.authentication_required:
            raise ValueError("Invalid local source")
        if info.snapshot_sha256 is not None and info.snapshot_sha256 != expected_sha256:
            raise ValueError("Snapshot mismatch")
        super().__init__(info.model_copy(update={"snapshot_sha256": expected_sha256}))
        with Path(path).open("rb") as stream:
            raw = stream.read(1048577)
        if len(raw) > 1048576 or hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("Feed integrity/size failure")
        data = strict_json(raw.decode(), 1048576)
        if (
            not isinstance(data, dict)
            or set(data) != {"schema_version", "source_id", "observations"}
            or data["schema_version"] != "intelligence_feed.v1"
            or data["source_id"] != info.source_id
        ):
            raise ValueError("Feed identity mismatch")
        if not isinstance(data["observations"], list) or len(data["observations"]) > 512:
            raise ValueError("Feed count limit")
        self._index: dict[tuple[Kind, str], list[Observation]] = {}
        for item in data["observations"]:
            record = Observation.model_validate(item)
            if record.source_id != info.source_id:
                raise ValueError("Source impersonation")
            indicator = normalize(record.indicator, record.kind)
            if indicator.normalized != record.indicator:
                raise ValueError("Feed indicator must be canonical")
            key = (record.kind, record.indicator)
            self._index.setdefault(key, []).append(record)
            if len(self._index[key]) > 4:
                raise ValueError("Too many observations for one indicator")

    def lookup(
        self, indicator: Indicator, checkpoint: Callable[[], None], timeout_seconds: float
    ) -> list[Observation]:
        checkpoint()
        return [
            o.model_copy(deep=True)
            for o in self._index.get((indicator.kind, indicator.normalized), [])
        ]


class SourceRegistry:
    def __init__(
        self,
        sources: Iterable[IntelligenceSource] = (),
        redactor: Redactor | None = None,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.sources: dict[str, IntelligenceSource] = {}
        self._identity: dict[str, dict[str, object]] = {}
        self._clock = clock
        self._now = now or (lambda: datetime.now(timezone.utc))
        self.redactor = redactor or Redactor()
        self._lock = threading.Lock()
        self._rates: dict[str, deque[float]] = {}
        self._cache: OrderedDict[tuple[str, Kind, str], tuple[float, Enrichment]] = OrderedDict()
        self.health: dict[str, str] = {}
        for source in sources:
            self.register(source)

    def register(self, source: IntelligenceSource) -> None:
        if (
            not isinstance(source, IntelligenceSource)
            or source.info.source_id in self.sources
            or len(self.sources) >= 4
        ):
            raise ValueError("Invalid, duplicate or excessive source")
        self.sources[source.info.source_id] = source
        self._identity[source.info.source_id] = source.info.model_dump(mode="json")
        self.health[source.info.source_id] = "UNKNOWN"

    def lookup(self, source_id: str, indicator: Indicator, session: ScopedSession) -> Enrichment:
        source = self.sources[source_id]
        info = source.info
        if info.model_dump(mode="json") != self._identity[source_id]:
            raise PermissionError("Source identity changed")
        now = self._now().isoformat()

        def receipt(
            status: EnrichmentStatus,
            observations: Iterable[Observation] = (),
            cached: bool = False,
            retrieved_at: str = now,
        ) -> Enrichment:
            return Enrichment(
                source=info,
                status=status,
                observations=list(observations),
                retrieved_at=retrieved_at,
                cached=cached,
            )

        session.checkpoint()
        checked = normalize(indicator.original, indicator.kind)
        if (
            checked.normalized != indicator.normalized
            or checked.indicator_id != indicator.indicator_id
            or checked.network_scope != indicator.network_scope
        ):
            return receipt("INELIGIBLE")
        if not info.enabled or not info.configured:
            return receipt("UNAVAILABLE")
        if indicator.kind not in info.supported_types:
            return receipt("UNSUPPORTED")
        # Local feeds may contain internal indicators. Remote disclosure is denied for nonpublic IPs.
        if info.source_type == "EXTERNAL" and indicator.network_scope not in {
            "PUBLIC",
            "NOT_APPLICABLE",
        }:
            return receipt("INELIGIBLE")
        if self.redactor.contains_secret(indicator.model_dump(mode="json")):
            return receipt("INELIGIBLE")
        key = (source_id, indicator.kind, indicator.normalized)
        with self._lock:
            cached = self._cache.get(key)
            if cached and cached[0] > self._clock():
                return cached[1].model_copy(update={"cached": True}, deep=True)
            self._cache.pop(key, None)
        deadline = self._clock() + info.timeout_seconds
        for attempt in range(2):
            session.checkpoint()
            with self._lock:
                queue = self._rates.setdefault(source_id, deque())
                while queue and queue[0] <= self._clock() - 60:
                    queue.popleft()
                if len(queue) >= info.requests_per_minute:
                    return receipt("RATE_LIMIT")
                queue.append(self._clock())
            try:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise SourceError("TIMEOUT")
                items = source.lookup(indicator, session.checkpoint, remaining)
                session.checkpoint()
                if self._clock() > deadline:
                    raise SourceError("TIMEOUT")
                if not isinstance(items, list) or len(items) > 4:
                    raise ValueError("Observation bound")
                observations = []
                seen = set()
                for item in items:
                    # Reparse even adapter-created objects; mutable nested lists are untrusted.
                    raw = item.model_dump(mode="json") if isinstance(item, Observation) else item
                    obs = Observation.model_validate(raw)
                    if (
                        obs.source_id != source_id
                        or obs.kind != indicator.kind
                        or obs.indicator != indicator.normalized
                    ):
                        raise ValueError("Source or indicator identity mismatch")
                    if self.redactor.contains_secret(raw):
                        raise ValueError("Credential-bearing source observation")
                    encoded = obs.model_dump_json()
                    if len(encoded.encode()) > 12000:
                        raise ValueError("Observation byte budget")
                    if encoded not in seen:
                        observations.append(obs)
                        seen.add(encoded)
                answer = receipt("OK" if observations else "NO_MATCH", observations)
                self.health[source_id] = "AVAILABLE"
                with self._lock:
                    self._cache[key] = (
                        self._clock() + info.cache_seconds,
                        answer.model_copy(deep=True),
                    )
                    while len(self._cache) > 256:
                        self._cache.popitem(last=False)
                return answer
            except SourceError as error:
                self.health[source_id] = error.category
                if error.retryable and attempt == 0 and deadline - self._clock() > 0.05:
                    session.context.cancellation.wait(0.05)
                    continue
                category = error.category
                if category == "TIMEOUT":
                    return receipt("TIMEOUT")
                if category == "RATE_LIMIT":
                    return receipt("RATE_LIMIT")
                return receipt("UNAVAILABLE")
            except (ExecutionStopped, PermissionError):
                raise
            except Exception:
                self.health[source_id] = "INVALID_RESPONSE"
                return receipt("INVALID_RESPONSE")
        return receipt("UNAVAILABLE")
