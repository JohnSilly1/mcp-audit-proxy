from __future__ import annotations

import pytest

from config import Settings


def test_shared_upstream_credential_requires_mcp_authentication() -> None:
    with pytest.raises(ValueError, match="authentication cannot be disabled"):
        Settings(
            mcp_upstream_bearer_token="fake-shared-upstream-token",
            require_mcp_authentication=False,
        )


def test_trusted_checkpoint_must_be_configured_as_a_pair() -> None:
    with pytest.raises(ValueError, match="configured together"):
        Settings(audit_trusted_checkpoint_count=12)


def test_allowed_origin_must_not_contain_a_path() -> None:
    with pytest.raises(ValueError, match="absolute HTTP"):
        Settings(allowed_origins=("https://agent.example/path",))


def test_security_sensitive_forwarded_header_is_rejected() -> None:
    with pytest.raises(ValueError, match="safe lowercase HTTP"):
        Settings(forwarded_request_headers=("cookie",))


def test_audit_event_limit_must_fit_inside_total_log_limit() -> None:
    with pytest.raises(ValueError, match="smaller than the total"):
        Settings(audit_max_bytes=100, audit_max_event_bytes=100)


def test_remote_upstream_requires_https() -> None:
    with pytest.raises(ValueError, match="must use HTTPS"):
        Settings(mcp_server_url="http://mcp.internal.example/mcp/rpc")


def test_loopback_http_upstream_remains_available_for_local_development() -> None:
    settings = Settings(mcp_server_url="http://127.0.0.1:8001/mcp/rpc")

    assert settings.mcp_server_url.scheme == "http"
