"""
Data models for the proxy rule engine.
Defines the standard structure for inspection results.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, List, Optional


class DecisionType(str, Enum):
    """Possible outcomes of request inspection."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    RATE_LIMIT = "RATE_LIMIT"


@dataclass
class Decision:
    """Result of running the rule engine on a request."""

    decision: DecisionType
    reasons: List[str] = field(default_factory=list)
    details: Optional[dict[str, Any]] = None

    def add_reason(self, rule_id: str) -> None:
        """Add a rule ID to the reasons list."""
        if rule_id not in self.reasons:
            self.reasons.append(rule_id)
