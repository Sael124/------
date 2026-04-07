"""
Per-IP rate limiting and temporary block (denylist).
In-memory implementation for course project.
"""

import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, Tuple

from .config import ProxyConfig
from .models import Decision, DecisionType


@dataclass
class RateLimitState:
    """Tracks request counts per (ip, endpoint, minute_bucket)."""

    counts: Dict[Tuple[str, str, int], int] = field(default_factory=lambda: defaultdict(int))
    block_violations: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    denylist: Dict[str, float] = field(default_factory=dict)  # ip -> expiry timestamp


class RateLimiter:
    """In-memory rate limiter with per-IP and per-endpoint tracking."""

    def __init__(self, config: ProxyConfig):
        self.config = config
        self._state = RateLimitState()

    def _minute_bucket(self) -> int:
        """Current minute as integer bucket for rate counting."""
        return int(time.time() // 60)

    def _get_endpoint_key(self, path: str) -> str:
        """Normalize path for rate limit key (use path or root)."""
        return path or "/"

    def is_denylisted(self, client_ip: str) -> bool:
        """Check if IP is temporarily blocked."""
        now = time.time()
        if client_ip in self._state.denylist:
            if self._state.denylist[client_ip] > now:
                return True
            else:
                del self._state.denylist[client_ip]
        return False

    def record_block_violation(self, client_ip: str) -> None:
        """Record that an IP triggered a BLOCK. May add to denylist."""
        self._state.block_violations[client_ip] += 1
        if self._state.block_violations[client_ip] >= self.config.block_violations_threshold:
            self._state.denylist[client_ip] = time.time() + self.config.block_duration_seconds
            self._state.block_violations[client_ip] = 0

    def check_rate_limit(self, client_ip: str, path: str) -> Decision:
        """
        Check if request should be rate limited.
        Returns RATE_LIMIT decision if over threshold, else ALLOW (for this check).
        """
        if self.is_denylisted(client_ip):
            return Decision(
                decision=DecisionType.RATE_LIMIT,
                reasons=["B2_TEMPORARY_BLOCK"],
                details={"message": "IP temporarily blocked due to repeated violations"},
            )

        endpoint = self._get_endpoint_key(path)
        bucket = self._minute_bucket()
        key = (client_ip, endpoint, bucket)
        self._state.counts[key] += 1
        count = self._state.counts[key]

        if count > self.config.requests_per_minute:
            return Decision(
                decision=DecisionType.RATE_LIMIT,
                reasons=["B1_RATE_LIMIT_EXCEEDED"],
                details={"count": count, "limit": self.config.requests_per_minute},
            )

        return Decision(decision=DecisionType.ALLOW, reasons=[])
