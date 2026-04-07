"""
Configuration for the reverse proxy.
Centralizes ports, origin URL, and rule thresholds.
"""

import os
from dataclasses import dataclass


@dataclass
class ProxyConfig:
    """Proxy configuration with sensible defaults."""

    # Server
    proxy_host: str = "0.0.0.0"
    proxy_port: int = 8081

    # Origin server
    origin_url: str = "http://127.0.0.1:8001"

    # Rate limiting
    requests_per_minute: int = 60
    block_violations_threshold: int = 5
    block_duration_seconds: int = 300  # 5 minutes temporary block

    # Multipart rules
    boundary_min_length: int = 10
    boundary_max_length: int = 200
    content_type_max_length: int = 256

    # Sensitive endpoints (paths that trigger strict mode)
    sensitive_endpoint_suffixes: tuple = (".action", ".do", ".struts")

    # Boundary allowed characters (alphanumeric + hyphen + underscore)
    boundary_safe_chars: str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"

    @classmethod
    def from_env(cls) -> "ProxyConfig":
        """Load configuration from environment variables with fallbacks."""
        return cls(
            proxy_host=os.getenv("PROXY_HOST", "0.0.0.0"),
            proxy_port=int(os.getenv("PROXY_PORT", "8081")),
            origin_url=os.getenv("ORIGIN_URL", "http://127.0.0.1:8001"),
            requests_per_minute=int(os.getenv("REQUESTS_PER_MINUTE", "60")),
            block_violations_threshold=int(os.getenv("BLOCK_VIOLATIONS_THRESHOLD", "5")),
            block_duration_seconds=int(os.getenv("BLOCK_DURATION_SECONDS", "300")),
            boundary_min_length=int(os.getenv("BOUNDARY_MIN_LENGTH", "10")),
            boundary_max_length=int(os.getenv("BOUNDARY_MAX_LENGTH", "200")),
            content_type_max_length=int(os.getenv("CONTENT_TYPE_MAX_LENGTH", "256")),
        )
