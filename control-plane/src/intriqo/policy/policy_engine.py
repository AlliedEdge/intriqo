"""Legacy entry point is fail-closed; use the server policy service for decisions.

Retained names prevent import breakage. Legacy requests lack source provenance,
policy integrity and ownership context, so they can never authorize an action.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class PolicyDecisionType(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"


@dataclass(frozen=True)
class PolicyDecision:
    decision: PolicyDecisionType
    reason: str
    conditions: dict[str, Any] = field(default_factory=dict)
    requires_approval_from: str | None = None


@dataclass(frozen=True)
class ActionRequest:
    action_type: str
    target: str
    parameters: dict[str, Any] = field(default_factory=dict)
    requesting_agent: str = ""
    justification: str = ""
    confidence: float = 0.0


class PolicyEngine:
    def evaluate(self, request):
        return PolicyDecision(PolicyDecisionType.DENY, "LEGACY_UNVERIFIED_REQUEST")
