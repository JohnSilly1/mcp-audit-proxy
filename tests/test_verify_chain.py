from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from main import HashChainAuditLog
from verify_chain import ChainVerificationError, verify_chain


def _create_log(path: Path, count: int = 3) -> list[bytes]:
    audit_log = HashChainAuditLog(path, lock_timeout_seconds=2)

    async def write() -> None:
        for index in range(count):
            await audit_log.append(
                agent_id="agent",
                tool_name="read_db",
                input_params={"index": index},
                status="BLOCKED" if index == count - 1 else "ALLOWED",
            )

    asyncio.run(write())
    return path.read_bytes().splitlines(keepends=True)


def test_verify_chain_recalculates_every_hash(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    _create_log(path)

    result = verify_chain(path)

    assert result.valid is True
    assert result.verified_records == 3
    assert len(result.chain_head_sha256) == 64
    assert result.first_timestamp is not None
    assert result.last_timestamp is not None


def test_modified_record_reports_exact_index(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    lines = _create_log(path)
    block = json.loads(lines[1])
    block["Input_Params"] = {"index": "tampered"}
    lines[1] = (json.dumps(block) + "\n").encode()
    path.write_bytes(b"".join(lines))

    with pytest.raises(ChainVerificationError) as captured:
        verify_chain(path)

    assert captured.value.record_index == 1
    assert captured.value.line_number == 2


def test_deleted_middle_record_reports_broken_successor(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    lines = _create_log(path)
    path.write_bytes(lines[0] + lines[2])

    with pytest.raises(ChainVerificationError) as captured:
        verify_chain(path)

    assert captured.value.record_index == 1
    assert "Previous_Hash" in captured.value.reason


def test_external_checkpoint_detects_deleted_tail(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    lines = _create_log(path)
    checkpoint = verify_chain(path)
    path.write_bytes(b"".join(lines[:-1]))

    with pytest.raises(ChainVerificationError) as captured:
        verify_chain(
            path,
            expected_count=checkpoint.verified_records,
            expected_head=checkpoint.chain_head_sha256,
        )

    assert captured.value.record_index == 2
    assert "record count" in captured.value.reason


def test_duplicate_key_in_log_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    path.write_text(
        '{"Timestamp":"x","Timestamp":"y"}\n',
        encoding="utf-8",
    )

    with pytest.raises(ChainVerificationError, match="duplicate JSON key") as captured:
        verify_chain(path)

    assert captured.value.record_index == 0


def test_trusted_prefix_checkpoint_allows_new_suffix(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    lines = _create_log(path, count=2)
    checkpoint = verify_chain(path)
    _create_log(path, count=1)

    result = verify_chain(
        path,
        trusted_checkpoint_count=checkpoint.verified_records,
        trusted_checkpoint_head=checkpoint.chain_head_sha256,
    )

    assert result.verified_records == 3
    assert result.trusted_checkpoint_verified is True
    assert len(lines) == 2


def test_trusted_prefix_checkpoint_detects_missing_history(tmp_path: Path) -> None:
    path = tmp_path / "audit_secure.log"
    lines = _create_log(path, count=3)
    checkpoint = verify_chain(path)
    path.write_bytes(b"".join(lines[:2]))

    with pytest.raises(ChainVerificationError) as captured:
        verify_chain(
            path,
            trusted_checkpoint_count=checkpoint.verified_records,
            trusted_checkpoint_head=checkpoint.chain_head_sha256,
        )

    assert captured.value.record_index == 2
    assert "shorter" in captured.value.reason
