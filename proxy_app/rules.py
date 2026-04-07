"""
Rule definitions for multipart and header inspection.
Equifax-inspired detection rules (E1-E4).
"""

import re
from typing import Optional

from .config import ProxyConfig
from .models import Decision, DecisionType


# Rule IDs
E1_BOUNDARY_MISSING = "E1_BOUNDARY_MISSING"
E2_SUSPICIOUS_CONTENT_TYPE = "E2_SUSPICIOUS_CONTENT_TYPE"
E3_CONTENT_TYPE_PARSE_FAIL = "E3_CONTENT_TYPE_PARSE_FAIL"
E4_STRICT_MODE_APPLIED = "E4_STRICT_MODE_APPLIED"

# Suspicious patterns in Content-Type (header injection style)
SUSPICIOUS_PATTERNS = [
    r"\$\{",  # Expression-like
    r"%\{",
    r"#\{",
    r"<%",    # JSP/template
    r"<\?",
    r"\r\n",  # CRLF injection
    r"\n",
    r"\r",
]


def _parse_content_type(raw: Optional[str]) -> Optional[tuple[str, dict[str, str]]]:
    """
    Strictly parse Content-Type header.
    Returns (media_type, params) or None on parse failure.
    """
    if not raw or not isinstance(raw, str):
        return None

    raw = raw.strip()
    if not raw:
        return None

    # Split by semicolon for parameters
    parts = raw.split(";", 1)
    media_type = parts[0].strip().lower()
    if not media_type or " " in media_type:
        return None

    params: dict[str, str] = {}
    if len(parts) > 1:
        param_str = parts[1].strip()
        for param in param_str.split(";"):
            param = param.strip()
            if "=" in param:
                name, _, value = param.partition("=")
                name = name.strip().lower()
                value = value.strip()
                if value.startswith('"') and value.endswith('"'):
                    value = value[1:-1]
                if name and value:
                    params[name] = value

    return (media_type, params)


def _is_multipart(content_type: Optional[str]) -> bool:
    """Check if Content-Type indicates multipart/form-data."""
    if not content_type:
        return False
    parsed = _parse_content_type(content_type)
    if not parsed:
        return False
    media_type, _ = parsed
    return media_type == "multipart/form-data"


def _validate_boundary(boundary: str, config: ProxyConfig) -> tuple[bool, Optional[str]]:
    """
    Validate boundary parameter.
    Returns (is_valid, error_reason).
    """
    if not boundary:
        return False, "boundary empty"
    if len(boundary) < config.boundary_min_length:
        return False, f"boundary too short (min {config.boundary_min_length})"
    if len(boundary) > config.boundary_max_length:
        return False, f"boundary too long (max {config.boundary_max_length})"
    safe_chars = set(config.boundary_safe_chars)
    for c in boundary:
        if c not in safe_chars:
            return False, f"boundary contains invalid character: {repr(c)}"
    return True, None


def rule_e1_boundary_validation(
    content_type: Optional[str],
    body: bytes,
    config: ProxyConfig,
    is_strict: bool,
) -> Optional[Decision]:
    """
    Rule E1: Multipart must have valid boundary and body must contain it.
    """
    if not _is_multipart(content_type):
        return None

    parsed = _parse_content_type(content_type)
    if not parsed:
        return Decision(
            decision=DecisionType.BLOCK,
            reasons=[E3_CONTENT_TYPE_PARSE_FAIL],
            details={"message": "Content-Type parse failed"},
        )

    _, params = parsed
    boundary = params.get("boundary")
    if not boundary:
        return Decision(
            decision=DecisionType.BLOCK,
            reasons=[E1_BOUNDARY_MISSING],
            details={"message": "multipart/form-data requires boundary parameter"},
        )

    valid, reason = _validate_boundary(boundary, config)
    if not valid:
        return Decision(
            decision=DecisionType.BLOCK,
            reasons=[E1_BOUNDARY_MISSING],
            details={"message": reason},
        )

    # Verify boundary appears in body (as --boundary or --boundary--)
    boundary_marker = boundary.encode("ascii", errors="replace")
    if boundary_marker not in body:
        return Decision(
            decision=DecisionType.BLOCK,
            reasons=[E1_BOUNDARY_MISSING],
            details={"message": "boundary not found in request body"},
        )

    return None


def rule_e2_suspicious_content_type(
    content_type: Optional[str],
    config: ProxyConfig,
) -> Optional[Decision]:
    """
    Rule E2: Reject Content-Type with suspicious patterns.
    """
    if not content_type:
        return None

    if len(content_type) > config.content_type_max_length:
        return Decision(
            decision=DecisionType.BLOCK,
            reasons=[E2_SUSPICIOUS_CONTENT_TYPE],
            details={"message": f"Content-Type exceeds max length ({config.content_type_max_length})"},
        )

    for pattern in SUSPICIOUS_PATTERNS:
        if re.search(pattern, content_type):
            return Decision(
                decision=DecisionType.BLOCK,
                reasons=[E2_SUSPICIOUS_CONTENT_TYPE],
                details={"message": f"suspicious pattern in Content-Type: {pattern}"},
            )

    return None


def rule_e3_strict_content_type_parsing(
    content_type: Optional[str],
    is_multipart_request: bool,
) -> Optional[Decision]:
    """
    Rule E3: Strict Content-Type parsing. If multipart indicated, parsing must succeed.
    """
    if not content_type:
        return None

    if is_multipart_request and "multipart" in content_type.lower():
        parsed = _parse_content_type(content_type)
        if not parsed:
            return Decision(
                decision=DecisionType.BLOCK,
                reasons=[E3_CONTENT_TYPE_PARSE_FAIL],
                details={"message": "invalid Content-Type format"},
            )

    return None


def rule_e4_strict_mode(
    path: str,
    config: ProxyConfig,
) -> bool:
    """
    Rule E4: Check if path matches sensitive endpoints (strict mode).
    Returns True if strict mode applies.
    """
    path_lower = path.lower()
    return any(path_lower.endswith(suffix) for suffix in config.sensitive_endpoint_suffixes)


def get_strict_config(config: ProxyConfig) -> ProxyConfig:
    """Return config with stricter thresholds for sensitive endpoints."""
    return ProxyConfig(
        proxy_host=config.proxy_host,
        proxy_port=config.proxy_port,
        origin_url=config.origin_url,
        requests_per_minute=config.requests_per_minute,
        block_violations_threshold=config.block_violations_threshold,
        block_duration_seconds=config.block_duration_seconds,
        boundary_min_length=max(10, config.boundary_min_length),
        boundary_max_length=min(100, config.boundary_max_length),
        content_type_max_length=min(128, config.content_type_max_length),
        sensitive_endpoint_suffixes=config.sensitive_endpoint_suffixes,
        boundary_safe_chars=config.boundary_safe_chars,
    )
