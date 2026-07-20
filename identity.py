from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

_MAX_JWT_CHARACTERS: Final = 16_384


class IdentityConfigurationError(RuntimeError):
    """Identity verification is not safely configured."""


class AuthenticationError(RuntimeError):
    """The supplied bearer token is absent or invalid."""


@dataclass(frozen=True, slots=True)
class AgentIdentity:
    agent_id: str
    agent_role: str


class JwtIdentityVerifier:
    """Verify an HS256 JWT issued by a trusted authentication gateway."""

    def __init__(
        self,
        secret: str,
        *,
        issuer: str,
        audience: str,
        clock_skew_seconds: int = 30,
        clock: Callable[[], float] = time.time,
    ) -> None:
        secret_bytes = secret.encode("utf-8")
        if len(secret_bytes) < 32:
            raise IdentityConfigurationError(
                "IDENTITY_JWT_SECRET must contain at least 32 UTF-8 bytes"
            )
        if not issuer or not audience:
            raise IdentityConfigurationError(
                "JWT issuer and audience must be non-empty"
            )
        self._secret = secret_bytes
        self._issuer = issuer
        self._audience = audience
        self._clock_skew_seconds = clock_skew_seconds
        self._clock = clock

    def verify_authorization_header(self, authorization: str | None) -> AgentIdentity:
        if authorization is None:
            raise AuthenticationError("Missing bearer token")

        scheme, separator, token = authorization.partition(" ")
        if separator != " " or scheme.lower() != "bearer" or not token:
            raise AuthenticationError("Invalid Authorization header")
        return self.verify_token(token)

    def verify_token(self, token: str) -> AgentIdentity:
        if len(token) > _MAX_JWT_CHARACTERS:
            raise AuthenticationError("JWT exceeds the configured safety limit")

        parts = token.split(".")
        if len(parts) != 3 or any(not part for part in parts):
            raise AuthenticationError("Malformed JWT")

        encoded_header, encoded_claims, encoded_signature = parts
        header = _decode_json_segment(encoded_header)
        claims = _decode_json_segment(encoded_claims)
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise AuthenticationError("JWT header and claims must be objects")
        if header.get("alg") != "HS256":
            raise AuthenticationError("Only HS256 JWTs are accepted")

        signed_data = f"{encoded_header}.{encoded_claims}".encode("ascii")
        expected_signature = hmac.new(
            self._secret, signed_data, hashlib.sha256
        ).digest()
        supplied_signature = _decode_base64url(encoded_signature)
        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise AuthenticationError("Invalid JWT signature")

        self._validate_registered_claims(claims)
        agent_id = claims.get("sub")
        agent_role = claims.get("role")
        if not isinstance(agent_id, str) or not agent_id:
            raise AuthenticationError("JWT sub claim must identify the agent")
        if not isinstance(agent_role, str) or not agent_role:
            raise AuthenticationError("JWT role claim must identify the agent role")
        return AgentIdentity(agent_id=agent_id, agent_role=agent_role)

    def _validate_registered_claims(self, claims: dict[str, object]) -> None:
        if claims.get("iss") != self._issuer:
            raise AuthenticationError("Invalid JWT issuer")

        audience = claims.get("aud")
        valid_audience = audience == self._audience
        if isinstance(audience, list):
            if not audience or any(
                not isinstance(item, str) or not item for item in audience
            ):
                raise AuthenticationError("JWT audience list must contain strings")
            valid_audience = self._audience in audience
        if not valid_audience:
            raise AuthenticationError("Invalid JWT audience")

        now = self._clock()
        expires_at = _numeric_claim(claims, "exp", required=True)
        if expires_at is None or expires_at <= now - self._clock_skew_seconds:
            raise AuthenticationError("JWT has expired")

        not_before = _numeric_claim(claims, "nbf", required=False)
        if not_before is not None and not_before > now + self._clock_skew_seconds:
            raise AuthenticationError("JWT is not active yet")

        issued_at = _numeric_claim(claims, "iat", required=False)
        if issued_at is not None and issued_at > now + self._clock_skew_seconds:
            raise AuthenticationError("JWT issued-at time is in the future")


def _numeric_claim(
    claims: dict[str, object], field: str, *, required: bool
) -> float | None:
    value = claims.get(field)
    if value is None and not required:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AuthenticationError(f"JWT {field} claim must be numeric")
    try:
        number = float(value)
    except (OverflowError, ValueError) as exc:
        raise AuthenticationError(
            f"JWT {field} claim is outside the finite range"
        ) from exc
    if not math.isfinite(number):
        raise AuthenticationError(f"JWT {field} claim must be finite")
    return number


def _decode_json_segment(segment: str) -> object:
    try:
        raw = _decode_base64url(segment)
        return json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_non_finite_claim,
            parse_float=_parse_finite_float_claim,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise AuthenticationError("JWT contains invalid JSON") from exc


def _decode_base64url(segment: str) -> bytes:
    try:
        encoded = segment.encode("ascii")
        padding = b"=" * (-len(encoded) % 4)
        return base64.b64decode(encoded + padding, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise AuthenticationError("JWT contains invalid base64url") from exc


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise AuthenticationError(f"JWT contains duplicate claim {key!r}")
        result[key] = value
    return result


def _reject_non_finite_claim(value: str) -> None:
    raise AuthenticationError(f"JWT contains non-finite number {value}")


def _parse_finite_float_claim(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise AuthenticationError("JWT contains an out-of-range number")
    return number
