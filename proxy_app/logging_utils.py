"""
Structured JSON logging for the proxy.
Logs every request with decision, reasons, and request_id.
Supports colored output in CMD (ALLOW=green, BLOCK=red, RATE_LIMIT=yellow).
"""

import json
import logging
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Optional

from colorama import Fore, Style, init as colorama_init

from .models import Decision, DecisionType

# Enable colored output on Windows CMD
colorama_init(autoreset=True)

# ANSI color codes by decision
DECISION_COLORS = {
    "ALLOW": Fore.GREEN,
    "BLOCK": Fore.RED,
    "RATE_LIMIT": Fore.YELLOW,
}


@dataclass
class RequestLogEntry:
    """Structured log entry for a single request."""

    timestamp: str
    request_id: str
    client_ip: str
    method: str
    path: str
    content_type: Optional[str]
    content_length: Optional[int]
    decision: str
    reasons: list[str]
    processing_time_ms: Optional[float] = None
    details: Optional[dict[str, Any]] = None


def _get_timestamp() -> str:
    """Return ISO format timestamp."""
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())


def generate_request_id() -> str:
    """Generate a unique request ID."""
    return str(uuid.uuid4())


def log_request(
    request_id: str,
    client_ip: str,
    method: str,
    path: str,
    content_type: Optional[str],
    content_length: Optional[int],
    decision: Decision,
    processing_time_ms: Optional[float] = None,
) -> None:
    """
    Write a structured log line for a request.
    Colored output in CMD: ALLOW=green, BLOCK=red, RATE_LIMIT=yellow.
    """
    entry = RequestLogEntry(
        timestamp=_get_timestamp(),
        request_id=request_id,
        client_ip=client_ip,
        method=method,
        path=path,
        content_type=content_type,
        content_length=content_length,
        decision=decision.decision.value,
        reasons=decision.reasons.copy(),
        processing_time_ms=processing_time_ms,
        details=decision.details,
    )
    entry_dict = asdict(entry)
    decision_val = decision.decision.value
    color = DECISION_COLORS.get(decision_val, "")
    reset = Style.RESET_ALL

    # Colored one-liner for CMD (easy to read during demo)
    time_ms = f" {processing_time_ms:.1f}ms" if processing_time_ms is not None else ""
    reasons_str = f" | {', '.join(decision.reasons)}" if decision.reasons else ""
    colored_line = (
        f"[{entry.timestamp}] {method} {path} | {client_ip} | "
        f"{color}{decision_val}{reset}{reasons_str}{time_ms}"
    )
    print(colored_line, flush=True)

    # Full JSON log (for evidence / log files)
    log_line = json.dumps(entry_dict, ensure_ascii=False)
    print(f"  {log_line}", flush=True)


def setup_logging(level: int = logging.INFO) -> None:
    """Configure application logging. JSON logs go to stdout."""
    logging.basicConfig(
        level=level,
        format="%(message)s",
        stream=sys.stdout,
        force=True,
    )
