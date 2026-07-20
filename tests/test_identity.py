from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from identity import AuthenticationError, JwtIdentityVerifier

_SECRET = "test-secret-that-is-at-least-32-bytes-long"


def _token(claims: dict[str, object], *, secret: str = _SECRET) -> str:
    def encode(value: object) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = encode({"alg": "HS256", "typ": "JWT"})
    payload = encode(claims)
    signature = hmac.new(
        secret.encode("utf-8"),
        f"{header}.{payload}".encode("ascii"),
        hashlib.sha256,
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    return f"{header}.{payload}.{encoded_signature}"


def _claims(**overrides: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": "issuer",
        "aud": "audience",
        "sub": "agent-1",
        "role": "support",
        "iat": 900,
        "exp": 1100,
    }
    claims.update(overrides)
    return claims


def _verifier() -> JwtIdentityVerifier:
    return JwtIdentityVerifier(
        _SECRET,
        issuer="issuer",
        audience="audience",
        clock_skew_seconds=0,
        clock=lambda: 1000,
    )


def test_valid_jwt_produces_trusted_identity() -> None:
    identity = _verifier().verify_authorization_header(f"Bearer {_token(_claims())}")

    assert identity.agent_id == "agent-1"
    assert identity.agent_role == "support"


@pytest.mark.parametrize(
    "token",
    [
        _token(_claims(), secret="different-secret-that-is-also-long-enough"),
        _token(_claims(exp=999)),
        _token(_claims(iss="attacker")),
        _token(_claims(aud="other")),
        _token(_claims(sub="")),
        _token(_claims(exp=float("inf"))),
        "not-a-jwt",
    ],
)
def test_invalid_jwt_is_rejected(token: str) -> None:
    with pytest.raises(AuthenticationError):
        _verifier().verify_authorization_header(f"Bearer {token}")


def test_pathological_integer_claim_is_a_controlled_authentication_error() -> None:
    def encode_raw(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    header = encode_raw(b'{"alg":"HS256"}')
    claims = encode_raw(
        b'{"iss":"issuer","aud":"audience","sub":"agent","role":"support",'
        + b'"exp":'
        + b"9" * 5000
        + b"}"
    )

    with pytest.raises(AuthenticationError, match="invalid JSON"):
        _verifier().verify_token(f"{header}.{claims}.AA")


def test_oversized_jwt_is_rejected_before_decoding() -> None:
    with pytest.raises(AuthenticationError, match="safety limit"):
        _verifier().verify_token("a" * 20_000)
