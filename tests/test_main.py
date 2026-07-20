from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import multiprocessing
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request
from starlette.responses import StreamingResponse

from config import Settings
from main import (
    GENESIS_HASH,
    AuditLogCorruptionError,
    AuditLogError,
    HashChainAuditLog,
    _proxy_request,
    create_app,
)

_TEST_JWT_SECRET = "test-secret-that-is-at-least-32-bytes-long"


def _process_append_worker(path: str, start: int, count: int) -> None:
    audit_log = HashChainAuditLog(Path(path), lock_timeout_seconds=10)

    async def append_records() -> None:
        for index in range(start, start + count):
            await audit_log.append(
                agent_id=f"process-agent-{index}",
                tool_name="parallel-tool",
                input_params={"index": index},
            )

    asyncio.run(append_records())


def _settings(log_path: Path, *, max_rate: int = 10) -> Settings:
    policy_path = log_path.parent / "policies.json"
    policy_path.write_text(
        json.dumps(
            {
                "policies": [
                    {
                        "agent_role": "test-role",
                        "allowed_tools": ["search", "parallel-tool"],
                        "denied_tools": ["delete_user", "execute_shell"],
                        "max_rate_per_minute": max_rate,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return Settings(
        mcp_server_url="https://mcp-upstream.test/mcp/rpc",
        audit_log_path=log_path,
        policy_file_path=policy_path,
        rate_limit_db_path=log_path.parent / "rate_limits.sqlite3",
        upstream_timeout_seconds=2,
        audit_lock_timeout_seconds=2,
        audit_verify_interval_seconds=3600,
        identity_jwt_secret=_TEST_JWT_SECRET,
        mcp_upstream_bearer_token="fake-upstream-token",
    )


def _authorization(agent_id: str = "agent-42", role: str = "test-role") -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    claims = {
        "iss": "mcp-auth-gateway",
        "aud": "mcp-proxy",
        "sub": agent_id,
        "role": role,
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600,
    }

    def encode(value: object) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    encoded_header = encode(header)
    encoded_claims = encode(claims)
    signed_data = f"{encoded_header}.{encoded_claims}".encode("ascii")
    signature = hmac.new(
        _TEST_JWT_SECRET.encode("utf-8"), signed_data, hashlib.sha256
    ).digest()
    encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"Bearer {encoded_header}.{encoded_claims}.{encoded_signature}"


def _expected_hash(block: dict[str, object]) -> str:
    values = [
        block["Timestamp"],
        block["Agent_ID"],
        block["Tool_Name"],
        block["Input_Params"],
        block["Previous_Hash"],
    ]
    if "STATUS" in block:
        values.append(block["STATUS"])
    canonical = json.dumps(
        values,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def test_tools_call_is_audited_before_forwarding(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        assert log_path.exists()
        forwarded.append(request)
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": 7, "result": {"ok": True}},
        )

    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(upstream),
    )
    payload = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {"query": "test"}},
    }
    authorization = _authorization()

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc?session=abc",
            json=payload,
            headers={"Authorization": authorization},
        )

    assert response.status_code == 200
    assert response.json()["result"] == {"ok": True}
    assert len(forwarded) == 1
    assert forwarded[0].url.query == b"session=abc"
    assert forwarded[0].headers["authorization"] == "Bearer fake-upstream-token"

    block = json.loads(log_path.read_text(encoding="utf-8"))
    assert block["Agent_ID"] == "agent-42"
    assert block["Tool_Name"] == "search"
    assert block["Input_Params"] == {"query": "test"}
    assert block["STATUS"] == "ALLOWED"
    assert block["Previous_Hash"] == GENESIS_HASH
    assert block["Current_Hash"] == _expected_hash(block)


def test_non_tool_call_is_forwarded_without_audit_record(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"

    def upstream(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(upstream),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            headers={"Authorization": _authorization()},
        )

    assert response.status_code == 200
    assert log_path.read_bytes() == b""


def test_concurrent_appends_form_one_valid_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    audit_logs = (
        HashChainAuditLog(log_path, lock_timeout_seconds=2),
        HashChainAuditLog(log_path, lock_timeout_seconds=2),
    )

    async def run() -> int:
        await asyncio.gather(
            *(
                audit_logs[index % len(audit_logs)].append(
                    agent_id=f"agent-{index}",
                    tool_name="parallel-tool",
                    input_params={"index": index},
                )
                for index in range(32)
            )
        )
        return await audit_logs[0].verify()

    assert asyncio.run(run()) == 32


def test_cross_process_appends_form_one_valid_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    context = multiprocessing.get_context("spawn")
    processes = [
        context.Process(
            target=_process_append_worker,
            args=(str(log_path), worker * 20, 20),
        )
        for worker in range(4)
    ]

    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)

    assert [process.exitcode for process in processes] == [0, 0, 0, 0]
    audit_log = HashChainAuditLog(log_path, lock_timeout_seconds=10)
    assert asyncio.run(audit_log.verify()) == 80


def test_legacy_chain_without_status_remains_compatible(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    legacy_block: dict[str, object] = {
        "Timestamp": "2026-07-19T00:00:00.000000Z",
        "Agent_ID": "legacy-agent",
        "Tool_Name": "search",
        "Input_Params": {"query": "legacy"},
        "Previous_Hash": GENESIS_HASH,
    }
    legacy_block["Current_Hash"] = _expected_hash(legacy_block)
    log_path.write_text(json.dumps(legacy_block) + "\n", encoding="utf-8")
    audit_log = HashChainAuditLog(log_path, lock_timeout_seconds=2)

    async def append_and_verify() -> int:
        await audit_log.append(
            agent_id="new-agent",
            tool_name="search",
            input_params={"query": "new"},
        )
        return await audit_log.verify()

    assert asyncio.run(append_and_verify()) == 2
    blocks = [
        json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    assert "STATUS" not in blocks[0]
    assert blocks[1]["STATUS"] == "ALLOWED"
    assert blocks[1]["Previous_Hash"] == blocks[0]["Current_Hash"]


def test_denied_tool_is_blocked_and_audited(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        forwarded.append(request)
        return httpx.Response(200)

    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(upstream),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            headers={"Authorization": _authorization()},
            json={
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "delete_user", "arguments": {"id": 123}},
            },
        )

    assert response.status_code == 403
    assert response.json() == {
        "jsonrpc": "2.0",
        "id": 8,
        "error": {"code": -32010, "message": "Security Policy Violation"},
    }
    assert forwarded == []
    block = json.loads(log_path.read_text(encoding="utf-8"))
    assert block["Tool_Name"] == "delete_user"
    assert block["STATUS"] == "BLOCKED"
    assert block["Current_Hash"] == _expected_hash(block)


def test_rate_limited_tool_is_blocked_and_audited(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        forwarded.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    app = create_app(
        _settings(log_path, max_rate=1),
        upstream_transport=httpx.MockTransport(upstream),
    )
    payload = {
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {"name": "search", "arguments": {"query": "test"}},
    }

    with TestClient(app) as client:
        first = client.post(
            "/mcp/rpc",
            headers={"Authorization": _authorization()},
            json=payload,
        )
        second = client.post(
            "/mcp/rpc",
            headers={"Authorization": _authorization()},
            json=payload,
        )

    assert first.status_code == 200
    assert second.status_code == 403
    assert len(forwarded) == 1
    blocks = [
        json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    assert [block["STATUS"] for block in blocks] == ["ALLOWED", "BLOCKED"]
    assert blocks[1]["Previous_Hash"] == blocks[0]["Current_Hash"]


def test_corrupt_chain_prevents_application_start(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    log_path.write_text('{"Current_Hash":"forged"}\n', encoding="utf-8")
    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(lambda _: httpx.Response(200)),
    )

    with (
        pytest.raises(AuditLogCorruptionError, match="supported schema"),
        TestClient(app),
    ):
        raise AssertionError("Application should not start with a corrupt audit log")


@pytest.mark.parametrize(
    ("body", "expected_code"),
    [
        (
            b'[{"jsonrpc":"2.0","id":1,"method":"tools/call",'
            b'"params":{"name":"delete_user","arguments":{}}}]',
            -32600,
        ),
        (
            b'{"jsonrpc":"2.0","id":2,"method":"tools/call",'
            b'"params":{"name":"delete_user","name":"search",'
            b'"arguments":{}}}',
            -32700,
        ),
        (
            b'{"jsonrpc":"2.0","id":3,"method":"tools/call",'
            b'"params":{"name":"search","arguments":{"value":1e400}}}',
            -32700,
        ),
        (b"[" * 1100 + b"0" + b"]" * 1100, -32700),
        (b'{"value":"\\ud800"}', -32700),
    ],
)
def test_ambiguous_json_never_reaches_upstream(
    tmp_path: Path, body: bytes, expected_code: int
) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            content=body,
            headers={
                "content-type": "application/json",
                "Authorization": _authorization(),
            },
        )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == expected_code
    assert forwarded == []
    if expected_code == -32600:
        block = json.loads(log_path.read_text(encoding="utf-8"))
        assert block["Tool_Name"] == "<jsonrpc-batch>"
        assert block["Input_Params"]["tool_call_count"] == 1
        assert block["STATUS"] == "BLOCKED"
    else:
        assert log_path.read_bytes() == b""


def test_agent_identity_in_body_is_not_trusted(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "agent_id": "body-spoofed-agent",
                "params": {"name": "search", "arguments": {}},
            },
        )

    assert response.status_code == 401
    assert forwarded == []
    block = json.loads(log_path.read_text(encoding="utf-8"))
    assert block["Agent_ID"] == "unknown"
    assert block["STATUS"] == "BLOCKED"


def test_request_body_limit_is_enforced_before_json_parsing(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    settings = _settings(log_path).copy(update={"max_request_body_bytes": 32})
    forwarded: list[httpx.Request] = []
    app = create_app(
        settings,
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post("/mcp/rpc", content=b"x" * 33)

    assert response.status_code == 413
    assert response.json()["error"]["code"] == -32011
    assert forwarded == []


def test_upstream_response_is_streamed_without_full_buffering() -> None:
    class TrackingStream(httpx.AsyncByteStream):
        def __init__(self) -> None:
            self.closed = False

        async def __aiter__(self):
            yield b"first"
            yield b"second"

        async def aclose(self) -> None:
            self.closed = True

    stream = TrackingStream()

    async def scenario() -> tuple[bytes, bytes, bool, bool]:
        async def upstream(_: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=stream,
            )

        scope = {
            "type": "http",
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/mcp/rpc",
            "raw_path": b"/mcp/rpc",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "server": ("proxy.test", 80),
            "root_path": "",
        }
        request = Request(scope)
        async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
            response = await _proxy_request(
                request,
                body=b"{}",
                client=client,
                target_url="http://upstream.test/mcp/rpc",
            )
            assert isinstance(response, StreamingResponse)
            iterator = response.body_iterator
            first = await anext(iterator)
            open_after_first_chunk = not stream.closed
            second = await anext(iterator)
            with pytest.raises(StopAsyncIteration):
                await anext(iterator)
            return first, second, open_after_first_chunk, stream.closed

    assert asyncio.run(scenario()) == (b"first", b"second", True, True)


def test_integrity_failure_is_latched_and_blocks_future_appends(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    audit_log = HashChainAuditLog(log_path, lock_timeout_seconds=2)

    async def seed() -> None:
        await audit_log.append(
            agent_id="agent",
            tool_name="search",
            input_params={"index": 1},
        )
        await audit_log.append(
            agent_id="agent",
            tool_name="search",
            input_params={"index": 2},
        )

    asyncio.run(seed())
    blocks = [
        json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()
    ]
    blocks[0]["Agent_ID"] = "tampered"
    log_path.write_text(
        "".join(json.dumps(block) + "\n" for block in blocks),
        encoding="utf-8",
    )

    with pytest.raises(AuditLogCorruptionError):
        asyncio.run(audit_log.verify())
    with pytest.raises(AuditLogError, match="previously failed"):
        asyncio.run(
            audit_log.append(
                agent_id="agent",
                tool_name="search",
                input_params={"index": 3},
            )
        )


def test_audit_size_limit_fails_closed(tmp_path: Path) -> None:
    audit_log = HashChainAuditLog(
        tmp_path / "audit_secure.log",
        lock_timeout_seconds=2,
        max_bytes=32,
    )

    with pytest.raises(AuditLogError, match="size limit"):
        asyncio.run(
            audit_log.append(
                agent_id="agent",
                tool_name="search",
                input_params={},
            )
        )


def test_oversized_audit_payload_is_replaced_by_sha256_commitment(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit_secure.log"
    audit_log = HashChainAuditLog(
        log_path,
        lock_timeout_seconds=2,
        max_event_bytes=64,
    )
    original = {"payload": "secret-value-" * 100}

    block = asyncio.run(
        audit_log.append(
            agent_id="agent",
            tool_name="search",
            input_params=original,
        )
    )

    commitment = block["Input_Params"]
    assert isinstance(commitment, dict)
    assert commitment["_audit_payload_truncated"] is True
    assert commitment["original_size_bytes"] > 64
    assert len(commitment["original_sha256"]) == 64
    assert "secret-value" not in log_path.read_text(encoding="utf-8")
    assert asyncio.run(audit_log.verify()) == 1


def test_oversized_existing_audit_log_prevents_startup(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    log_path.write_bytes(b"x" * 33)
    audit_log = HashChainAuditLog(log_path, lock_timeout_seconds=2, max_bytes=32)

    with pytest.raises(AuditLogError, match="exceeds"):
        asyncio.run(audit_log.verify())


def test_live_audit_file_replacement_is_latched_and_blocks_append(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "audit_secure.log"
    audit_log = HashChainAuditLog(log_path, lock_timeout_seconds=2)
    asyncio.run(
        audit_log.append(
            agent_id="agent",
            tool_name="search",
            input_params={"index": 1},
        )
    )
    log_path.unlink()

    # Many filesystems (including the one these tests run on) reuse the
    # freed inode as soon as a new file is created at the same path, so the
    # identity check alone does not see this as a "different" file. A
    # replacement smaller than the original is still caught, just by the
    # size check rather than the identity check.
    with pytest.raises(AuditLogCorruptionError, match="truncated"):
        asyncio.run(
            audit_log.append(
                agent_id="agent",
                tool_name="search",
                input_params={"index": 2},
            )
        )
    with pytest.raises(AuditLogError, match="previously failed"):
        asyncio.run(audit_log.assert_continuity())


def test_unhashed_extra_audit_field_is_rejected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    audit_log = HashChainAuditLog(log_path, lock_timeout_seconds=2)
    asyncio.run(
        audit_log.append(
            agent_id="agent",
            tool_name="search",
            input_params={},
        )
    )
    block = json.loads(log_path.read_text(encoding="utf-8"))
    block["Injected_Unhashed_Field"] = "tamper"
    log_path.write_text(json.dumps(block) + "\n", encoding="utf-8")

    with pytest.raises(AuditLogCorruptionError, match="supported schema"):
        asyncio.run(audit_log.verify())


def test_incomplete_final_audit_record_blocks_append(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    first = HashChainAuditLog(log_path, lock_timeout_seconds=2)
    asyncio.run(
        first.append(
            agent_id="agent",
            tool_name="search",
            input_params={},
        )
    )
    log_path.write_bytes(log_path.read_bytes().rstrip(b"\n"))
    fresh_process = HashChainAuditLog(log_path, lock_timeout_seconds=2)

    with pytest.raises(AuditLogCorruptionError, match="incomplete"):
        asyncio.run(
            fresh_process.append(
                agent_id="agent",
                tool_name="search",
                input_params={},
            )
        )


def test_pathological_json_integer_returns_parse_error(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            content=b'{"value":' + b"9" * 5000 + b"}",
            headers={"content-type": "application/json"},
        )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32700
    assert forwarded == []


def test_non_tool_mcp_request_requires_authentication(tmp_path: Path) -> None:
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(tmp_path / "audit_secure.log"),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "resources/list"},
        )

    assert response.status_code == 401
    assert forwarded == []


def test_untrusted_origin_is_rejected_before_forwarding(tmp_path: Path) -> None:
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(tmp_path / "audit_secure.log"),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            headers={
                "Authorization": _authorization(),
                "Origin": "https://attacker.example",
            },
        )

    assert response.status_code == 403
    assert forwarded == []


def test_mcp_routing_header_mismatch_is_rejected(tmp_path: Path) -> None:
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(tmp_path / "audit_secure.log"),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search", "arguments": {}},
            },
            headers={
                "Authorization": _authorization(),
                "Mcp-Method": "initialize",
                "Mcp-Name": "search",
            },
        )

    assert response.status_code == 400
    assert forwarded == []


def test_non_object_tool_arguments_are_blocked_and_audited(tmp_path: Path) -> None:
    log_path = tmp_path / "audit_secure.log"
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(log_path),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search", "arguments": ["not", "an", "object"]},
            },
            headers={"Authorization": _authorization()},
        )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32602
    assert forwarded == []
    block = json.loads(log_path.read_text(encoding="utf-8"))
    assert block["STATUS"] == "BLOCKED"


def test_api_documentation_is_disabled_by_default(tmp_path: Path) -> None:
    app = create_app(
        _settings(tmp_path / "audit_secure.log"),
        upstream_transport=httpx.MockTransport(lambda _: httpx.Response(200)),
    )

    with TestClient(app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_only_allowlisted_headers_cross_the_upstream_trust_boundary(
    tmp_path: Path,
) -> None:
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(tmp_path / "audit_secure.log"),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            headers={
                "Authorization": _authorization(),
                "Cookie": "admin_session=attacker",
                "X-Authenticated-User": "admin",
                "Mcp-Session-Id": "safe-session-id",
            },
        )

    assert response.status_code == 200
    assert len(forwarded) == 1
    assert "cookie" not in forwarded[0].headers
    assert "x-authenticated-user" not in forwarded[0].headers
    assert forwarded[0].headers["mcp-session-id"] == "safe-session-id"
    assert forwarded[0].headers["authorization"] == "Bearer fake-upstream-token"


def test_allowed_origin_can_reach_upstream(tmp_path: Path) -> None:
    forwarded: list[httpx.Request] = []
    settings = _settings(tmp_path / "audit_secure.log").copy(
        update={"allowed_origins": ("https://agent.example",)}
    )
    app = create_app(
        settings,
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            headers={
                "Authorization": _authorization(),
                "Origin": "https://agent.example",
            },
        )

    assert response.status_code == 200
    assert len(forwarded) == 1


def test_duplicate_authorization_headers_fail_closed(tmp_path: Path) -> None:
    forwarded: list[httpx.Request] = []
    app = create_app(
        _settings(tmp_path / "audit_secure.log"),
        upstream_transport=httpx.MockTransport(
            lambda request: forwarded.append(request) or httpx.Response(200)
        ),
    )

    token = _authorization()
    with TestClient(app) as client:
        response = client.post(
            "/mcp/rpc",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            headers=[("Authorization", token), ("Authorization", token)],
        )

    assert response.status_code == 401
    assert forwarded == []
