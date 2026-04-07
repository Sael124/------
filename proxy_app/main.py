"""
FastAPI reverse proxy with security inspection.
All requests go through the rule engine before forwarding.
"""

import time
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.datastructures import Headers

from .config import ProxyConfig
from .forwarder import forward_request
from .inspector import Inspector, RequestContext
from .logging_utils import generate_request_id, log_request
from .models import DecisionType


def _headers_to_dict(headers: Headers) -> dict[str, str]:
    """Convert Starlette Headers to plain dict."""
    return dict(headers)


def _get_client_ip(request: Request) -> str:
    """Extract client IP, considering X-Forwarded-For."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def create_app(config: Optional[ProxyConfig] = None) -> FastAPI:
    """Create and configure the proxy application."""
    config = config or ProxyConfig.from_env()
    inspector = Inspector(config)
    app = FastAPI(title="Security Reverse Proxy")

    @app.get("/", response_class=HTMLResponse)
    async def proxy_root():
        """דף ראשי שמזהה שזה שרת Proxy."""
        return """
        <!DOCTYPE html>
        <html>
        <head><meta charset="utf-8"><title>Proxy</title></head>
        <body style="font-family: Arial; text-align: center; padding: 50px;">
            <h1>Proxy</h1>
            <p>זהו שרת Proxy (שרת מתווך)</p>
        </body>
        </html>
        """

    @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
    async def proxy_handler(request: Request, path: str):
        path = "/" + path if not path.startswith("/") else path
        full_path = path
        query_string = request.scope.get("query_string", b"").decode("utf-8")

        request_id = generate_request_id()
        client_ip = _get_client_ip(request)
        start_time = time.perf_counter()

        # Read body once (required for inspection and forwarding)
        body = await request.body()
        headers_dict = _headers_to_dict(request.headers)
        content_type = request.headers.get("content-type")
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                content_length = int(content_length)
            except ValueError:
                content_length = None

        # Build request context
        ctx = RequestContext(
            client_ip=client_ip,
            method=request.method,
            path=full_path,
            query_string=query_string,
            headers=headers_dict,
            body=body,
            content_type=content_type,
            content_length=content_length,
        )

        # Run rule engine
        decision = inspector.inspect(ctx)

        processing_time_ms = (time.perf_counter() - start_time) * 1000

        # Log
        log_request(
            request_id=request_id,
            client_ip=client_ip,
            method=request.method,
            path=full_path,
            content_type=content_type,
            content_length=content_length,
            decision=decision,
            processing_time_ms=processing_time_ms,
        )

        # BLOCK -> 403
        if decision.decision == DecisionType.BLOCK:
            return JSONResponse(
                status_code=403,
                content={
                    "decision": "BLOCK",
                    "reasons": decision.reasons,
                    "request_id": request_id,
                    "details": decision.details or {},
                },
            )

        # RATE_LIMIT -> 429
        if decision.decision == DecisionType.RATE_LIMIT:
            return JSONResponse(
                status_code=429,
                content={
                    "decision": "RATE_LIMIT",
                    "reasons": decision.reasons,
                    "request_id": request_id,
                    "details": decision.details or {},
                },
            )

        # ALLOW -> forward to origin
        try:
            status_code, response_headers, response_body = await forward_request(
                method=request.method,
                path=full_path,
                query_string=query_string,
                headers=request.headers,
                body=body,
                origin_url=config.origin_url,
            )
        except Exception as e:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "Bad Gateway",
                    "message": str(e),
                    "request_id": request_id,
                },
            )

        return Response(
            content=response_body,
            status_code=status_code,
            headers=response_headers,
        )

    return app


app = create_app()
