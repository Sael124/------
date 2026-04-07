"""
Unit tests for Content-Type parsing and boundary validation rules.
"""

import pytest

from proxy_app.config import ProxyConfig
from proxy_app.models import DecisionType
from proxy_app.rules import (
    E1_BOUNDARY_MISSING,
    E2_SUSPICIOUS_CONTENT_TYPE,
    E3_CONTENT_TYPE_PARSE_FAIL,
    rule_e1_boundary_validation,
    rule_e2_suspicious_content_type,
    rule_e3_strict_content_type_parsing,
    rule_e4_strict_mode,
)


@pytest.fixture
def config():
    return ProxyConfig(
        boundary_min_length=10,
        boundary_max_length=200,
        content_type_max_length=256,
    )


class TestRuleE1:
    """Tests for E1 boundary validation."""

    def test_multipart_without_boundary_blocked(self, config):
        result = rule_e1_boundary_validation(
            "multipart/form-data",
            b"some body",
            config,
            False,
        )
        assert result is not None
        assert result.decision == DecisionType.BLOCK
        assert E1_BOUNDARY_MISSING in result.reasons

    def test_multipart_with_valid_boundary_allowed(self, config):
        boundary = "----WebKitFormBoundary12345"
        body = f"--{boundary}\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\ndata\r\n--{boundary}--\r\n".encode()
        result = rule_e1_boundary_validation(
            f"multipart/form-data; boundary={boundary}",
            body,
            config,
            False,
        )
        assert result is None

    def test_multipart_boundary_not_in_body_blocked(self, config):
        boundary = "----WebKitFormBoundary12345"
        body = b"completely different body without boundary"
        result = rule_e1_boundary_validation(
            f"multipart/form-data; boundary={boundary}",
            body,
            config,
            False,
        )
        assert result is not None
        assert result.decision == DecisionType.BLOCK
        assert E1_BOUNDARY_MISSING in result.reasons

    def test_non_multipart_returns_none(self, config):
        result = rule_e1_boundary_validation(
            "application/json",
            b'{"x": 1}',
            config,
            False,
        )
        assert result is None


class TestRuleE2:
    """Tests for E2 suspicious Content-Type."""

    def test_expression_prefix_blocked(self, config):
        result = rule_e2_suspicious_content_type(
            "multipart/form-data; boundary=${malicious}",
            config,
        )
        assert result is not None
        assert result.decision == DecisionType.BLOCK
        assert E2_SUSPICIOUS_CONTENT_TYPE in result.reasons

    def test_excessive_length_blocked(self, config):
        long_ct = "multipart/form-data; boundary=" + "x" * 300
        result = rule_e2_suspicious_content_type(long_ct, config)
        assert result is not None
        assert result.decision == DecisionType.BLOCK

    def test_normal_content_type_allowed(self, config):
        result = rule_e2_suspicious_content_type(
            "multipart/form-data; boundary=----WebKitFormBoundary12345",
            config,
        )
        assert result is None


class TestRuleE3:
    """Tests for E3 strict Content-Type parsing."""

    def test_invalid_format_blocked(self):
        result = rule_e3_strict_content_type_parsing(
            "multipart/form-data invalid stuff",
            True,
        )
        assert result is not None
        assert result.decision == DecisionType.BLOCK
        assert E3_CONTENT_TYPE_PARSE_FAIL in result.reasons

    def test_valid_multipart_allowed(self):
        result = rule_e3_strict_content_type_parsing(
            "multipart/form-data; boundary=----WebKitFormBoundary12345",
            True,
        )
        assert result is None


class TestRuleE4:
    """Tests for E4 strict mode (sensitive endpoints)."""

    def test_action_endpoint_triggers_strict(self, config):
        assert rule_e4_strict_mode("/api/submit.action", config) is True
        assert rule_e4_strict_mode("/struts/upload.do", config) is True

    def test_normal_path_no_strict(self, config):
        assert rule_e4_strict_mode("/health", config) is False
        assert rule_e4_strict_mode("/upload", config) is False
