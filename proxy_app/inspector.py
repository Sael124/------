"""
Rule engine: inspects requests and returns ALLOW/BLOCK/RATE_LIMIT decisions.
Runs rules in order: rate limit first, then multipart, then header sanity.
"""

from dataclasses import dataclass
from typing import Optional

from .config import ProxyConfig
from .models import Decision, DecisionType
from .ratelimit import RateLimiter
from .rules import (
    E4_STRICT_MODE_APPLIED,
    get_strict_config,
    rule_e1_boundary_validation,
    rule_e2_suspicious_content_type,
    rule_e3_strict_content_type_parsing,
    rule_e4_strict_mode,
)


@dataclass
class RequestContext:
    """All data needed to inspect a request."""

    client_ip: str
    method: str
    path: str
    query_string: str
    headers: dict[str, str]
    body: bytes
    content_type: Optional[str] = None
    content_length: Optional[int] = None


def _get_content_type(headers: dict[str, str]) -> Optional[str]:
    """Extract Content-Type from headers (case-insensitive)."""
    for key, value in headers.items():
        if key.lower() == "content-type":
            return value
    return None


def _is_multipart(content_type: Optional[str]) -> bool:
    """Check if Content-Type indicates multipart."""
    if not content_type:
        return False
    return "multipart/form-data" in content_type.lower()


class Inspector:
    """Runs the rule engine on request context."""

    def __init__(self, config: ProxyConfig):
        self.config = config
        self.rate_limiter = RateLimiter(config)

    def inspect(self, ctx: RequestContext) -> Decision:
        """
        Run all rules in order. First blocking decision wins.
        """
        # 1. Rate limit check (includes denylist)
        rate_decision = self.rate_limiter.check_rate_limit(ctx.client_ip, ctx.path)
        if rate_decision.decision != DecisionType.ALLOW:
            return rate_decision

        # 2. Determine if strict mode applies (E4)
        is_strict = rule_e4_strict_mode(ctx.path, self.config)
        effective_config = get_strict_config(self.config) if is_strict else self.config

        if is_strict:
            # Log that strict mode was applied (but don't block yet)
            pass  # Will be reflected in details if we need it

        # 3. E2: Suspicious Content-Type (check before E1/E3 for early rejection)
        if ctx.content_type:
            e2 = rule_e2_suspicious_content_type(ctx.content_type, effective_config)
            if e2:
                self.rate_limiter.record_block_violation(ctx.client_ip)
                return e2

        # 4. E3: Strict Content-Type parsing
        is_multipart = _is_multipart(ctx.content_type)
        if is_multipart:
            e3 = rule_e3_strict_content_type_parsing(ctx.content_type, is_multipart)
            if e3:
                self.rate_limiter.record_block_violation(ctx.client_ip)
                return e3

        # 5. E1: Boundary validation for multipart
        if is_multipart:
            e1 = rule_e1_boundary_validation(
                ctx.content_type,
                ctx.body,
                effective_config,
                is_strict,
            )
            if e1:
                self.rate_limiter.record_block_violation(ctx.client_ip)
                return e1

        # All checks passed
        reasons = [E4_STRICT_MODE_APPLIED] if is_strict else []
        return Decision(decision=DecisionType.ALLOW, reasons=reasons)
