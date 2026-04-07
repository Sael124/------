"""
Forward requests to the origin server.
Handles safe header filtering and body forwarding.
"""

import httpx
from starlette.datastructures import Headers

# Hop-by-hop headers that must not be forwarded (RFC 2616)
HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})


def _filter_headers(headers: Headers, origin_host: str) -> dict[str, str]:
    """
    Filter and prepare headers for forwarding.
    Removes hop-by-hop headers and sets Host correctly.
    """
    result: dict[str, str] = {}
    for name, value in headers.items():
        name_lower = name.lower()
        if name_lower in HOP_BY_HOP_HEADERS:
            continue
        if name_lower == "host":
            # Use origin host from URL
            result["Host"] = origin_host
            continue
        result[name] = value
    if "Host" not in result:
        result["Host"] = origin_host
    return result


def _get_origin_host(origin_url: str) -> str:
    """Extract host from origin URL for Host header."""
    from urllib.parse import urlparse
    parsed = urlparse(origin_url)
    host = parsed.hostname or "localhost"
    port = parsed.port
    if port and port not in (80, 443):
        return f"{host}:{port}"
    return host


async def forward_request(
    method: str,
    path: str,
    query_string: str,
    headers: Headers,
    body: bytes,
    origin_url: str,
) -> tuple[int, dict[str, str], bytes]:
    """
    Forward the request to the origin and return (status_code, headers, body).
    """
    url = origin_url.rstrip("/") + path
    if query_string:
        url += "?" + query_string

    origin_host = _get_origin_host(origin_url)
    forward_headers = _filter_headers(headers, origin_host)

    async with httpx.AsyncClient() as client:
        response = await client.request(
            method=method,
            url=url,
            headers=forward_headers,
            content=body,
            timeout=30.0,
        )

    # Build response headers (filter hop-by-hop from response too)
    response_headers = {}
    for name, value in response.headers.items():
        if name.lower() not in HOP_BY_HOP_HEADERS:
            response_headers[name] = value

    return response.status_code, response_headers, response.content
