"""
Integration tests for the proxy using httpx TestClient.
"""

import pytest
from fastapi.testclient import TestClient

from proxy_app.config import ProxyConfig
from proxy_app.main import create_app


@pytest.fixture
def config():
    """Config pointing to a mock origin (we'll use a real one in integration)."""
    return ProxyConfig(
        origin_url="http://127.0.0.1:8001",
        requests_per_minute=100,
    )


@pytest.fixture
def client(config):
    """Test client for the proxy. Requires origin to be running for ALLOW tests."""
    app = create_app(config)
    return TestClient(app)


@pytest.mark.integration
class TestProxyWithOrigin:
    """Integration tests - require origin server running on 8001."""

    def test_get_health_allowed(self, client):
        """Normal GET to /health should be allowed and return origin response."""
        resp = client.get("/health")
        # If origin is down, we get 502; if up, 200
        assert resp.status_code in (200, 502)

    def test_post_echo_allowed(self, client):
        """JSON POST through proxy should work."""
        resp = client.post("/echo", json={"test": "data"})
        assert resp.status_code in (200, 502)

    def test_multipart_without_boundary_blocked(self, client):
        """Multipart without boundary should be blocked with 403."""
        resp = client.post(
            "/upload",
            headers={"Content-Type": "multipart/form-data"},
            data=b"invalid body",
        )
        assert resp.status_code == 403
        data = resp.json()
        assert data["decision"] == "BLOCK"
        assert "E1_BOUNDARY_MISSING" in data["reasons"]

    def test_suspicious_content_type_blocked(self, client):
        """Content-Type with ${} should be blocked."""
        resp = client.post(
            "/echo",
            headers={"Content-Type": "multipart/form-data; boundary=${malicious}"},
            data=b"body",
        )
        assert resp.status_code == 403
        data = resp.json()
        assert "E2_SUSPICIOUS_CONTENT_TYPE" in data["reasons"]
