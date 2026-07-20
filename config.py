from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

try:
    # Pydantic 2 keeps the Pydantic 1 settings API in this compatibility namespace.
    from pydantic.v1 import (
        AnyHttpUrl,
        BaseSettings,
        Field,
        SecretStr,
        root_validator,
        validator,
    )
except ImportError:  # pragma: no cover - compatibility with older Pydantic 1 releases
    from pydantic import (
        AnyHttpUrl,
        BaseSettings,
        Field,
        SecretStr,
        root_validator,
        validator,
    )


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables."""

    mcp_server_url: AnyHttpUrl = "http://127.0.0.1:8001/mcp/rpc"
    audit_log_path: Path = Path("audit_secure.log")
    policy_file_path: Path = Path("policies.json")
    rate_limit_db_path: Path = Path("policy_rate_limits.sqlite3")
    upstream_timeout_seconds: float = Field(default=30.0, gt=0)
    audit_lock_timeout_seconds: float = Field(default=30.0, gt=0)
    audit_verify_interval_seconds: float = Field(default=30.0, gt=0)
    audit_max_bytes: int = Field(default=1_073_741_824, gt=0)
    audit_max_event_bytes: int = Field(default=65_536, gt=0)
    max_request_body_bytes: int = Field(default=1_048_576, gt=0)
    identity_jwt_secret: SecretStr = SecretStr("")
    identity_jwt_issuer: str = "mcp-auth-gateway"
    identity_jwt_audience: str = "mcp-proxy"
    identity_jwt_clock_skew_seconds: int = Field(default=30, ge=0, le=300)
    mcp_upstream_bearer_token: SecretStr = SecretStr("")
    require_mcp_authentication: bool = True
    allowed_origins: tuple[str, ...] = ()
    forwarded_request_headers: tuple[str, ...] = (
        "accept",
        "accept-encoding",
        "content-type",
        "last-event-id",
        "mcp-method",
        "mcp-name",
        "mcp-protocol-version",
        "mcp-session-id",
        "traceparent",
        "tracestate",
        "user-agent",
    )
    audit_trusted_checkpoint_count: int | None = Field(default=None, ge=0)
    audit_trusted_checkpoint_head: str | None = None
    compliance_export_roles: tuple[str, ...] = ("auditor", "compliance_admin")
    compliance_export_max_concurrency: int = Field(default=1, ge=1, le=32)
    compliance_export_wait_timeout_seconds: float = Field(default=1.0, gt=0, le=30)
    compliance_system_id: str = "mcp-audit-proxy"
    eu_ai_act_annex_iii_category: str | None = None
    expose_api_docs: bool = False

    @validator("mcp_server_url")
    def validate_upstream_url(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        loopback_hosts = {"127.0.0.1", "localhost", "::1"}
        if value.scheme != "https" and value.host not in loopback_hosts:
            raise ValueError("remote MCP upstream URLs must use HTTPS")
        if value.user is not None or value.password is not None or value.fragment:
            raise ValueError(
                "MCP upstream URL must not contain credentials or a fragment"
            )
        return value

    @validator("identity_jwt_issuer", "identity_jwt_audience")
    def validate_jwt_context(cls, value: str) -> str:
        if not value:
            raise ValueError("JWT issuer and audience must be non-empty")
        return value

    @validator("mcp_upstream_bearer_token")
    def validate_upstream_token(cls, value: SecretStr) -> SecretStr:
        token = value.get_secret_value()
        allowed = frozenset(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/="
        )
        if token and any(character not in allowed for character in token):
            raise ValueError("upstream bearer token is not a valid bearer value")
        return value

    @validator("allowed_origins")
    def validate_allowed_origins(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(value) != len(set(value)):
            raise ValueError("allowed origins must be unique")
        for origin in value:
            parsed = urlsplit(origin)
            if (
                not origin
                or parsed.scheme not in {"http", "https"}
                or not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError(
                    "allowed origins must be absolute HTTP(S) origins without "
                    "credentials, paths, queries, or fragments"
                )
        return value

    @validator("forwarded_request_headers")
    def validate_forwarded_headers(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        forbidden = {
            "authorization",
            "connection",
            "content-length",
            "cookie",
            "host",
            "proxy-authorization",
            "transfer-encoding",
        }
        if len(value) != len(set(value)):
            raise ValueError("forwarded request headers must be unique")
        for name in value:
            if (
                not name
                or name != name.lower()
                or name in forbidden
                or any(
                    not (
                        character.isascii()
                        and (character.isalnum() or character in "!#$%&'*+-.^_`|~")
                    )
                    for character in name
                )
            ):
                raise ValueError(
                    "forwarded request headers must be safe lowercase HTTP field names"
                )
        return value

    @validator("audit_trusted_checkpoint_head")
    def validate_checkpoint_head(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if (
            len(value) != 64
            or value != value.lower()
            or any(character not in "0123456789abcdef" for character in value)
        ):
            raise ValueError(
                "audit trusted checkpoint head must be a lowercase SHA-256 hex digest"
            )
        return value

    @validator("compliance_export_roles")
    def validate_compliance_roles(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if (
            not value
            or any(not role for role in value)
            or len(value) != len(set(value))
        ):
            raise ValueError("compliance export roles must be unique non-empty strings")
        return value

    @validator("compliance_system_id")
    def validate_system_id(cls, value: str) -> str:
        if not value:
            raise ValueError("compliance system id must be non-empty")
        return value

    @root_validator
    def validate_security_configuration(
        cls, values: dict[str, object]
    ) -> dict[str, object]:
        checkpoint_count = values.get("audit_trusted_checkpoint_count")
        checkpoint_head = values.get("audit_trusted_checkpoint_head")
        if (checkpoint_count is None) != (checkpoint_head is None):
            raise ValueError(
                "audit trusted checkpoint count and head must be configured together"
            )

        upstream_token = values.get("mcp_upstream_bearer_token")
        if (
            isinstance(upstream_token, SecretStr)
            and upstream_token.get_secret_value()
            and values.get("require_mcp_authentication") is not True
        ):
            raise ValueError(
                "MCP authentication cannot be disabled while a shared upstream token "
                "is configured"
            )

        configured_paths = [
            values.get("audit_log_path"),
            values.get("policy_file_path"),
            values.get("rate_limit_db_path"),
        ]
        resolved_paths = [
            path.resolve(strict=False)
            for path in configured_paths
            if isinstance(path, Path)
        ]
        if len(resolved_paths) != len(set(resolved_paths)):
            raise ValueError(
                "audit log, policy file, and rate-limit database must use "
                "distinct paths"
            )
        audit_max_bytes = values.get("audit_max_bytes")
        audit_max_event_bytes = values.get("audit_max_event_bytes")
        if (
            isinstance(audit_max_bytes, int)
            and isinstance(audit_max_event_bytes, int)
            and audit_max_event_bytes >= audit_max_bytes
        ):
            raise ValueError(
                "audit max event bytes must be smaller than the total audit size limit"
            )
        return values

    class Config:
        case_sensitive = False
        allow_mutation = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
