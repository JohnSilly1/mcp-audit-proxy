from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from config import Settings
from main import _release_compliance_slot_when_done, create_app

_SECRET = "compliance-test-secret-that-is-at-least-32-bytes"


def _bearer(agent_id: str, role: str) -> str:
    def encode(value: object) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    header = encode({"alg": "HS256", "typ": "JWT"})
    claims = encode(
        {
            "iss": "mcp-auth-gateway",
            "aud": "mcp-proxy",
            "sub": agent_id,
            "role": role,
            "iat": int(time.time()),
            "exp": int(time.time()) + 3600,
        }
    )
    signature = (
        base64.urlsafe_b64encode(
            hmac.new(
                _SECRET.encode(),
                f"{header}.{claims}".encode(),
                hashlib.sha256,
            ).digest()
        )
        .rstrip(b"=")
        .decode()
    )
    return f"Bearer {header}.{claims}.{signature}"


def _settings(root: Path) -> Settings:
    policy_path = root / "policies.json"
    policy_path.write_text(
        json.dumps(
            {
                "policies": [
                    {
                        "agent_role": "support",
                        "allowed_tools": ["read_db"],
                        "denied_tools": ["delete_user"],
                        "max_rate_per_minute": 10,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return Settings(
        mcp_server_url="https://upstream.test/mcp/rpc",
        audit_log_path=root / "audit_secure.log",
        policy_file_path=policy_path,
        rate_limit_db_path=root / "rate.sqlite3",
        identity_jwt_secret=_SECRET,
        audit_verify_interval_seconds=3600,
        eu_ai_act_annex_iii_category="Annex III category declared by test operator",
    )


def _period_params() -> dict[str, str]:
    now = datetime.now(timezone.utc)
    return {
        "start": (now - timedelta(minutes=1)).isoformat(),
        "end": (now + timedelta(minutes=1)).isoformat(),
    }


def test_auditor_can_export_verified_period_metrics(tmp_path: Path) -> None:
    settings = _settings(tmp_path)

    def upstream(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": payload["id"], "result": {}},
        )

    app = create_app(settings, upstream_transport=httpx.MockTransport(upstream))
    with TestClient(app) as client:
        allowed = client.post(
            "/mcp/rpc",
            headers={"Authorization": _bearer("agent-1", "support")},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_db", "arguments": {}},
            },
        )
        blocked = client.post(
            "/mcp/rpc",
            headers={"Authorization": _bearer("agent-1", "support")},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "delete_user", "arguments": {}},
            },
        )
        response = client.get(
            "/api/v1/compliance/export",
            params=_period_params(),
            headers={"Authorization": _bearer("auditor-1", "auditor")},
        )

    assert allowed.status_code == 200
    assert blocked.status_code == 403
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "attachment" in response.headers["content-disposition"]
    report = response.json()
    assert report["metrics"]["checked_tool_calls"] == 2
    assert report["metrics"]["allowed_tool_calls"] == 1
    assert report["metrics"]["blocked_security_events"] == 1
    assert report["integrity"]["status"] == "VALID"
    assert report["integrity"]["verified_records_entire_chain"] == 2
    assert report["system"]["total_process_uptime_seconds"] >= 0
    assert (
        report["regulatory_evidence"]["iso_iec_42001_2023"]["certification_claim"]
        is False
    )


def test_compliance_export_requires_auditor_role(tmp_path: Path) -> None:
    app = create_app(
        _settings(tmp_path),
        upstream_transport=httpx.MockTransport(lambda _: httpx.Response(200)),
    )
    with TestClient(app) as client:
        unauthenticated = client.get(
            "/api/v1/compliance/export",
            params=_period_params(),
        )
        unauthorized = client.get(
            "/api/v1/compliance/export",
            params=_period_params(),
            headers={"Authorization": _bearer("agent-1", "support")},
        )

    assert unauthenticated.status_code == 401
    assert unauthorized.status_code == 403


def test_integrity_failure_returns_untrusted_report(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    app = create_app(
        settings,
        upstream_transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "result": {}}
            )
        ),
    )
    with TestClient(app) as client:
        client.post(
            "/mcp/rpc",
            headers={"Authorization": _bearer("agent-1", "support")},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_db", "arguments": {}},
            },
        )
        block = json.loads(settings.audit_log_path.read_text(encoding="utf-8"))
        block["Tool_Name"] = "tampered"
        settings.audit_log_path.write_text(json.dumps(block) + "\n", encoding="utf-8")

        response = client.get(
            "/api/v1/compliance/export",
            params=_period_params(),
            headers={"Authorization": _bearer("auditor-1", "auditor")},
        )

    assert response.status_code == 409
    report = response.json()
    assert report["integrity"]["status"] == "INVALID"
    assert report["integrity"]["first_invalid_record_index"] == 0
    assert report["metrics"]["status"] == "UNAVAILABLE_UNTRUSTED_AUDIT_DATA"


def test_live_log_replacement_makes_export_fail_closed(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    app = create_app(
        settings,
        upstream_transport=httpx.MockTransport(
            lambda _: httpx.Response(
                200, json={"jsonrpc": "2.0", "id": 1, "result": {}}
            )
        ),
    )
    with TestClient(app) as client:
        call = client.post(
            "/mcp/rpc",
            headers={"Authorization": _bearer("agent-1", "support")},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "read_db", "arguments": {}},
            },
        )
        assert call.status_code == 200
        settings.audit_log_path.unlink()

        response = client.get(
            "/api/v1/compliance/export",
            params=_period_params(),
            headers={"Authorization": _bearer("auditor-1", "auditor")},
        )

    assert response.status_code == 409
    report = response.json()
    assert report["integrity"]["status"] == "INVALID"
    assert report["metrics"]["status"] == "UNAVAILABLE_UNTRUSTED_AUDIT_DATA"


def test_cancelled_export_capacity_is_released_after_worker_finishes() -> None:
    async def scenario() -> bool:
        semaphore = asyncio.Semaphore(0)

        async def finish_later() -> object:
            await asyncio.sleep(0)
            return object()

        task = asyncio.create_task(finish_later())
        task.add_done_callback(
            lambda completed: _release_compliance_slot_when_done(completed, semaphore)
        )
        await task
        await asyncio.sleep(0)
        await asyncio.wait_for(semaphore.acquire(), timeout=0.1)
        return True

    assert asyncio.run(scenario()) is True
