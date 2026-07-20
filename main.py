from __future__ import annotations

import asyncio
import errno
import hashlib
import hmac
import json
import logging
import math
import os
import time
from collections.abc import AsyncIterator, Iterator, Mapping
from contextlib import asynccontextmanager, contextmanager, suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Final, TypeAlias, cast

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.datastructures import Headers

from compliance_export import (
    ComplianceDataError,
    generate_compliance_report,
    generate_integrity_failure_report,
)
from config import Settings, get_settings
from identity import AuthenticationError, JwtIdentityVerifier
from policy_engine import PolicyConfigurationError, PolicyEngine
from verify_chain import ChainAccessError, ChainVerificationError

logger = logging.getLogger(__name__)

GENESIS_HASH: Final = "0" * 64
AUDITED_METHOD: Final = "tools/call"
MISSING_TOOL_NAME: Final = "<missing>"
BATCH_TOOL_NAME: Final = "<jsonrpc-batch>"
UNKNOWN_AGENT_ID: Final = "unknown"
AUDIT_STATUS_ALLOWED: Final = "ALLOWED"
AUDIT_STATUS_BLOCKED: Final = "BLOCKED"
SECURITY_POLICY_ERROR_CODE: Final = -32010
REQUEST_TOO_LARGE_ERROR_CODE: Final = -32011
ORIGIN_REJECTED_ERROR_CODE: Final = -32012
ROUTING_METADATA_ERROR_CODE: Final = -32013
_AUDIT_STATUSES: Final = frozenset({AUDIT_STATUS_ALLOWED, AUDIT_STATUS_BLOCKED})
_TOOL_NAME_CHARACTERS: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
)

JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]

_HOP_BY_HOP_HEADERS: Final = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_REQUEST_ONLY_HEADERS: Final = frozenset({"authorization", "content-length", "host"})
_DEFAULT_FORWARDED_REQUEST_HEADERS: Final = (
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
_LOCK_RETRY_SECONDS: Final = 0.05


class AuditLogError(RuntimeError):
    """The audit log could not be safely read or updated."""


class AuditLogCorruptionError(AuditLogError):
    """The existing audit hash-chain is malformed or inconsistent."""


class JsonPayloadError(ValueError):
    """The request body is not strict, unambiguous JSON."""


class RequestBodyTooLargeError(ValueError):
    """The request body exceeded the configured gateway limit."""


class _FileLock:
    """Small cross-platform adapter around an advisory exclusive file lock."""

    def __init__(self, handle: BinaryIO) -> None:
        self._handle = handle

    def acquire_nonblocking(self) -> None:
        self._handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(self._handle.fileno(), msvcrt.LK_NBLCK, 1)
            return

        import fcntl

        fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def release(self) -> None:
        self._handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
            return

        import fcntl

        fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def _exclusive_file_lock(handle: BinaryIO, timeout_seconds: float) -> Iterator[None]:
    lock = _FileLock(handle)
    deadline = time.monotonic() + timeout_seconds

    while True:
        try:
            lock.acquire_nonblocking()
            break
        except OSError as exc:
            if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                raise AuditLogError("Failed to acquire the audit file lock") from exc

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AuditLogError(
                    "Timed out while waiting for the audit file lock"
                ) from exc
            time.sleep(min(_LOCK_RETRY_SECONDS, remaining))

    try:
        yield
    finally:
        try:
            lock.release()
        except OSError as exc:
            raise AuditLogError("Failed to release the audit file lock") from exc


class HashChainAuditLog:
    """Append-only JSON Lines audit log linked with SHA-256 hashes.

    Blocking filesystem work runs in a worker thread. An asyncio lock prevents this
    process from occupying many worker threads while the cross-process file lock is
    held by another request or process.
    """

    def __init__(
        self,
        path: Path,
        lock_timeout_seconds: float = 30.0,
        max_bytes: int = 1_073_741_824,
        max_event_bytes: int = 65_536,
        trusted_checkpoint_count: int | None = None,
        trusted_checkpoint_head: str | None = None,
    ) -> None:
        if (trusted_checkpoint_count is None) != (trusted_checkpoint_head is None):
            raise ValueError(
                "trusted checkpoint count and head must be supplied together"
            )
        if trusted_checkpoint_count is not None and trusted_checkpoint_count < 0:
            raise ValueError("trusted checkpoint count cannot be negative")
        if trusted_checkpoint_head is not None and (
            len(trusted_checkpoint_head) != 64
            or any(
                character not in "0123456789abcdef"
                for character in trusted_checkpoint_head
            )
        ):
            raise ValueError(
                "trusted checkpoint head must be a lowercase SHA-256 digest"
            )
        self._path = path
        self._lock_timeout_seconds = lock_timeout_seconds
        self._max_bytes = max_bytes
        self._max_event_bytes = max_event_bytes
        self._trusted_checkpoint_count = trusted_checkpoint_count
        self._trusted_checkpoint_head = trusted_checkpoint_head
        self._process_lock = asyncio.Lock()
        self._integrity_failure: AuditLogError | None = None
        self._observed_file_identity: tuple[int, int] | None = None
        self._observed_file_size = 0
        self._observed_chain_head = GENESIS_HASH

    async def verify(self) -> int:
        """Verify the complete chain and return its number of blocks."""

        async with self._process_lock:
            try:
                return await asyncio.to_thread(self._verify_sync)
            except AuditLogError as exc:
                self._integrity_failure = exc
                raise

    async def append(
        self,
        *,
        agent_id: str,
        tool_name: str,
        input_params: JsonValue,
        status: str = AUDIT_STATUS_ALLOWED,
    ) -> Mapping[str, JsonValue]:
        """Append one durable block after validating the current chain tip."""

        if not isinstance(agent_id, str) or not agent_id:
            raise AuditLogError("Agent identifier is invalid for audit logging")
        if not isinstance(tool_name, str) or not tool_name:
            raise AuditLogError("Tool name is invalid for audit logging")
        if status not in _AUDIT_STATUSES:
            raise AuditLogError(f"Unsupported audit status: {status}")
        if self._integrity_failure is not None:
            raise AuditLogError(
                "Audit integrity verification previously failed"
            ) from self._integrity_failure

        async with self._process_lock:
            try:
                return await asyncio.to_thread(
                    self._append_sync,
                    agent_id,
                    tool_name,
                    input_params,
                    status,
                )
            except AuditLogError as exc:
                self._integrity_failure = exc
                raise

    async def assert_continuity(self) -> None:
        """Reject file replacement or truncation since this process observed it."""

        if self._integrity_failure is not None:
            raise AuditLogError(
                "Audit integrity verification previously failed"
            ) from self._integrity_failure
        async with self._process_lock:
            try:
                await asyncio.to_thread(self._assert_continuity_sync)
            except AuditLogError as exc:
                self._integrity_failure = exc
                raise

    def _verify_sync(self) -> int:
        with self._open_locked_log() as handle:
            self._assert_file_continuity(handle)
            handle.seek(0, os.SEEK_END)
            if handle.tell() > self._max_bytes:
                raise AuditLogError("Audit log exceeds its configured size limit")
            handle.seek(0)
            expected_previous_hash = GENESIS_HASH
            block_count = 0
            checkpoint_verified = self._trusted_checkpoint_count is None
            if self._trusted_checkpoint_count == 0:
                if not hmac.compare_digest(
                    GENESIS_HASH, cast(str, self._trusted_checkpoint_head)
                ):
                    raise AuditLogCorruptionError(
                        "Genesis does not match the trusted audit checkpoint"
                    )
                checkpoint_verified = True

            for line_number, raw_line in enumerate(handle, start=1):
                line = raw_line.rstrip(b"\r\n")
                if not line:
                    raise AuditLogCorruptionError(
                        f"Audit log contains an empty record at line {line_number}"
                    )

                block = _decode_block(line, line_number=line_number)
                if block["Previous_Hash"] != expected_previous_hash:
                    raise AuditLogCorruptionError(
                        f"Audit hash-chain link is invalid at line {line_number}"
                    )

                _validate_block_hash(block, line_number=line_number)
                expected_previous_hash = cast(str, block["Current_Hash"])
                block_count += 1

                if block_count == self._trusted_checkpoint_count:
                    if not hmac.compare_digest(
                        expected_previous_hash,
                        cast(str, self._trusted_checkpoint_head),
                    ):
                        raise AuditLogCorruptionError(
                            "Audit prefix does not match the trusted checkpoint "
                            f"at line {line_number}"
                        )
                    checkpoint_verified = True

            if not checkpoint_verified:
                raise AuditLogCorruptionError(
                    "Audit log is shorter than the trusted checkpoint"
                )

            self._record_file_state(handle, expected_previous_hash)
            return block_count

    def _append_sync(
        self,
        agent_id: str,
        tool_name: str,
        input_params: JsonValue,
        status: str,
    ) -> Mapping[str, JsonValue]:
        with self._open_locked_log() as handle:
            initial_stat = self._assert_file_continuity(handle)
            previous_hash = _read_chain_tip(handle)
            # Gated on size equality on purpose: multiple cooperating
            # processes may legitimately append to the same locked file
            # between this process's observations, which grows the file
            # without this process having done it. That legitimate case
            # must not be flagged. The trade-off (documented in
            # DEPLOYMENT.md) is that a replacement file that is not smaller
            # than the original can still slip past this specific check if
            # the filesystem also reuses the freed inode; closing that gap
            # without breaking multi-process append needs a per-file
            # identity marker beyond (inode, size), which is not yet
            # implemented.
            if (
                self._observed_file_identity is not None
                and initial_stat.st_size == self._observed_file_size
                and not hmac.compare_digest(previous_hash, self._observed_chain_head)
            ):
                raise AuditLogCorruptionError(
                    "Audit chain head changed without an append"
                )
            timestamp = (
                datetime.now(timezone.utc)
                .isoformat(timespec="microseconds")
                .replace("+00:00", "Z")
            )
            bounded_agent_id = _bounded_audit_text(
                agent_id, max_bytes=512, label="agent-id"
            )
            bounded_tool_name = _bounded_audit_text(
                tool_name, max_bytes=256, label="tool-name"
            )
            bounded_input_params = _bounded_audit_value(
                input_params, max_bytes=self._max_event_bytes
            )
            unsigned_block: dict[str, JsonValue] = {
                "Timestamp": timestamp,
                "Agent_ID": bounded_agent_id,
                "Tool_Name": bounded_tool_name,
                "Input_Params": bounded_input_params,
                "Previous_Hash": previous_hash,
                "STATUS": status,
            }
            current_hash = _calculate_hash(unsigned_block)
            block: dict[str, JsonValue] = {
                **unsigned_block,
                "Current_Hash": current_hash,
            }

            try:
                encoded_block = (
                    json.dumps(
                        block,
                        ensure_ascii=False,
                        separators=(",", ":"),
                        allow_nan=False,
                    ).encode("utf-8")
                    + b"\n"
                )
            except (TypeError, ValueError, RecursionError, OverflowError) as exc:
                raise AuditLogError(
                    "Tool input parameters are not valid JSON values"
                ) from exc

            handle.seek(0, os.SEEK_END)
            if handle.tell() + len(encoded_block) > self._max_bytes:
                raise AuditLogError("Audit log reached its configured size limit")
            view = memoryview(encoded_block)
            while view:
                written = handle.write(view)
                if written is None or written <= 0:
                    raise AuditLogError("Failed to append a complete audit block")
                view = view[written:]
            handle.flush()
            os.fsync(handle.fileno())
            self._record_file_state(handle, current_hash)
            return block

    def _assert_continuity_sync(self) -> None:
        with self._open_locked_log() as handle:
            file_stat = self._assert_file_continuity(handle)
            if (
                self._observed_file_identity is not None
                and file_stat.st_size == self._observed_file_size
            ):
                current_head = _read_chain_tip(handle)
                if not hmac.compare_digest(current_head, self._observed_chain_head):
                    raise AuditLogCorruptionError(
                        "Audit chain head changed without an append"
                    )

    def _assert_file_continuity(self, handle: BinaryIO) -> os.stat_result:
        try:
            file_stat = os.fstat(handle.fileno())
        except OSError as exc:
            raise AuditLogError("Cannot inspect the audit log file") from exc
        identity = (file_stat.st_dev, file_stat.st_ino)
        if (
            self._observed_file_identity is not None
            and identity != self._observed_file_identity
        ):
            raise AuditLogCorruptionError(
                "Audit log file was replaced while the service was running"
            )
        if file_stat.st_size < self._observed_file_size:
            raise AuditLogCorruptionError(
                "Audit log file was truncated while the service was running"
            )
        return file_stat

    def _record_file_state(self, handle: BinaryIO, chain_head: str) -> None:
        try:
            file_stat = os.fstat(handle.fileno())
        except OSError as exc:
            raise AuditLogError("Cannot inspect the audit log file") from exc
        self._observed_file_identity = (file_stat.st_dev, file_stat.st_ino)
        self._observed_file_size = file_stat.st_size
        self._observed_chain_head = chain_head

    @contextmanager
    def _open_locked_log(self) -> Iterator[BinaryIO]:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.is_symlink():
                raise AuditLogError("Audit log path must not be a symbolic link")
            open_flags = os.O_RDWR | os.O_APPEND | os.O_CREAT
            if hasattr(os, "O_BINARY"):
                open_flags |= os.O_BINARY
            if hasattr(os, "O_CLOEXEC"):
                open_flags |= os.O_CLOEXEC
            if hasattr(os, "O_NOFOLLOW"):
                open_flags |= os.O_NOFOLLOW
            descriptor = os.open(self._path, open_flags, 0o600)
            try:
                if os.name != "nt":
                    os.fchmod(descriptor, 0o600)
                handle = os.fdopen(descriptor, "a+b", buffering=0)
            except BaseException:
                os.close(descriptor)
                raise

            with handle, _exclusive_file_lock(handle, self._lock_timeout_seconds):
                yield handle
        except AuditLogError:
            raise
        except OSError as exc:
            raise AuditLogError("Audit log filesystem operation failed") from exc


def _bounded_audit_text(value: str, *, max_bytes: int, label: str) -> str:
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        encoded = value.encode("utf-8", errors="surrogatepass")
        digest = hashlib.sha256(encoded).hexdigest()
        return f"<{label}:invalid-unicode-sha256:{digest}>"
    if len(encoded) <= max_bytes:
        return value
    digest = hashlib.sha256(encoded).hexdigest()
    return f"<{label}:sha256:{digest}>"


def _bounded_audit_value(value: JsonValue, *, max_bytes: int) -> JsonValue:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise AuditLogError("Tool input parameters are not valid JSON values") from exc
    if len(encoded) <= max_bytes:
        return value
    return {
        "_audit_payload_truncated": True,
        "original_size_bytes": len(encoded),
        "original_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def _calculate_hash(unsigned_block: Mapping[str, JsonValue]) -> str:
    """Hash canonical block fields, retaining compatibility with legacy blocks."""

    canonical_values = [
        unsigned_block["Timestamp"],
        unsigned_block["Agent_ID"],
        unsigned_block["Tool_Name"],
        unsigned_block["Input_Params"],
        unsigned_block["Previous_Hash"],
    ]
    if "STATUS" in unsigned_block:
        canonical_values.append(unsigned_block["STATUS"])
    try:
        canonical = json.dumps(
            canonical_values,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (KeyError, TypeError, ValueError, RecursionError, OverflowError) as exc:
        raise AuditLogCorruptionError(
            "Audit block contains invalid hash input"
        ) from exc
    return hashlib.sha256(canonical).hexdigest()


def _decode_block(
    raw_line: bytes, *, line_number: int | None = None
) -> dict[str, JsonValue]:
    location = f" at line {line_number}" if line_number is not None else ""
    try:
        value = json.loads(
            raw_line,
            object_pairs_hook=lambda pairs: _unique_audit_object(
                pairs, location=location
            ),
            parse_constant=lambda constant: _reject_audit_constant(
                constant, location=location
            ),
            parse_float=lambda number: _parse_finite_audit_float(
                number, location=location
            ),
        )
    except AuditLogCorruptionError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise AuditLogCorruptionError(f"Invalid JSON audit record{location}") from exc

    if not isinstance(value, dict):
        raise AuditLogCorruptionError(f"Audit record is not an object{location}")

    legacy_fields = {
        "Timestamp",
        "Agent_ID",
        "Tool_Name",
        "Input_Params",
        "Previous_Hash",
        "Current_Hash",
    }
    actual_fields = frozenset(value)
    if actual_fields not in {
        frozenset(legacy_fields),
        frozenset(legacy_fields | {"STATUS"}),
    }:
        raise AuditLogCorruptionError(
            f"Audit record fields do not match a supported schema{location}"
        )

    required_string_fields = (
        "Timestamp",
        "Agent_ID",
        "Tool_Name",
        "Previous_Hash",
        "Current_Hash",
    )
    if any(not isinstance(value.get(field), str) for field in required_string_fields):
        raise AuditLogCorruptionError(f"Audit record has invalid fields{location}")
    for field in ("Previous_Hash", "Current_Hash"):
        digest = cast(str, value[field])
        if len(digest) != 64 or any(
            character not in "0123456789abcdef" for character in digest
        ):
            raise AuditLogCorruptionError(f"Audit record has invalid {field}{location}")
    if "STATUS" in value:
        status = value["STATUS"]
        if not isinstance(status, str) or status not in _AUDIT_STATUSES:
            raise AuditLogCorruptionError(f"Audit record has invalid STATUS{location}")
    return cast(dict[str, JsonValue], value)


def _unique_audit_object(
    pairs: list[tuple[str, JsonValue]], *, location: str
) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    for key, value in pairs:
        if key in result:
            raise AuditLogCorruptionError(
                f"Audit record contains duplicate key {key!r}{location}"
            )
        result[key] = value
    return result


def _reject_audit_constant(value: str, *, location: str) -> None:
    raise AuditLogCorruptionError(
        f"Audit record contains non-finite number {value}{location}"
    )


def _parse_finite_audit_float(value: str, *, location: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise AuditLogCorruptionError(
            f"Audit record contains an out-of-range number{location}"
        )
    return number


def _validate_block_hash(
    block: Mapping[str, JsonValue],
    *,
    line_number: int | None = None,
) -> None:
    location = f" at line {line_number}" if line_number is not None else ""
    current_hash = cast(str, block["Current_Hash"])
    expected_hash = _calculate_hash(block)
    if not hmac.compare_digest(current_hash, expected_hash):
        raise AuditLogCorruptionError(f"Audit record hash is invalid{location}")


def _read_chain_tip(handle: BinaryIO) -> str:
    raw_line = _read_last_line(handle)
    if raw_line is None:
        return GENESIS_HASH

    block = _decode_block(raw_line)
    _validate_block_hash(block)
    return cast(str, block["Current_Hash"])


def _read_last_line(handle: BinaryIO) -> bytes | None:
    """Read the final complete record without loading the log into memory."""

    handle.seek(0, os.SEEK_END)
    file_end = handle.tell()
    if file_end == 0:
        return None

    handle.seek(file_end - 1)
    if handle.read(1) != b"\n":
        raise AuditLogCorruptionError("Audit log ends with an incomplete record")

    line_end = file_end - 1
    if line_end > 0:
        handle.seek(line_end - 1)
        if handle.read(1) == b"\r":
            line_end -= 1

    position = line_end
    while position > 0:
        chunk_start = max(0, position - 8192)
        handle.seek(chunk_start)
        chunk = handle.read(position - chunk_start)
        newline_index = chunk.rfind(b"\n")
        if newline_index >= 0:
            line_start = chunk_start + newline_index + 1
            break
        position = chunk_start
    else:
        line_start = 0

    handle.seek(line_start)
    return handle.read(line_end - line_start).rstrip(b"\r")


def _parse_json(body: bytes) -> JsonValue:
    try:
        value = cast(
            JsonValue,
            json.loads(
                body,
                object_pairs_hook=_unique_json_object,
                parse_constant=_reject_non_finite_number,
                parse_float=_parse_finite_float,
            ),
        )
        _validate_json_unicode(value)
        return value
    except JsonPayloadError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise JsonPayloadError("Request body is not valid JSON") from exc


def _unique_json_object(pairs: list[tuple[str, JsonValue]]) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    for key, value in pairs:
        if key in result:
            raise JsonPayloadError(f"Duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _reject_non_finite_number(value: str) -> None:
    raise JsonPayloadError(f"Non-finite JSON number is not allowed: {value}")


def _parse_finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise JsonPayloadError("JSON number is outside the finite float range")
    return number


_MAX_JSON_NESTING_DEPTH: Final = 1000


def _validate_json_unicode(value: JsonValue) -> None:
    # Depth is tracked explicitly rather than relying on the interpreter to
    # raise RecursionError: the C-accelerated json scanner does not consume
    # Python stack frames the same way the pure-Python decoder does, so
    # pathologically deep input can parse successfully instead of failing,
    # and this walk is itself iterative (no call-stack growth) precisely so
    # it can enforce the limit deterministically instead of inheriting it.
    pending: list[tuple[JsonValue, int]] = [(value, 0)]
    while pending:
        current, depth = pending.pop()
        if depth > _MAX_JSON_NESTING_DEPTH:
            raise JsonPayloadError("JSON exceeds maximum nesting depth")
        if isinstance(current, str):
            if any(0xD800 <= ord(character) <= 0xDFFF for character in current):
                raise JsonPayloadError("JSON contains an unpaired Unicode surrogate")
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)
        elif isinstance(current, dict):
            pending.extend((key, depth + 1) for key in current.keys())
            pending.extend((item, depth + 1) for item in current.values())


async def _read_limited_body(request: Request, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise RequestBodyTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


def _tool_call_details(
    payload: JsonValue | None,
) -> tuple[str, JsonValue] | None:
    if not isinstance(payload, dict) or payload.get("method") != AUDITED_METHOD:
        return None

    params = payload.get("params")
    if isinstance(params, dict):
        raw_tool_name = params.get("name")
        tool_name = (
            raw_tool_name
            if isinstance(raw_tool_name, str) and raw_tool_name
            else MISSING_TOOL_NAME
        )
        input_params = params.get("arguments", {})
    else:
        tool_name = MISSING_TOOL_NAME
        input_params = params
    return tool_name, cast(JsonValue, input_params)


def _is_valid_tool_call(tool_name: str, input_params: JsonValue) -> bool:
    return (
        1 <= len(tool_name) <= 128
        and all(character in _TOOL_NAME_CHARACTERS for character in tool_name)
        and isinstance(input_params, dict)
    )


def _origin_is_allowed(headers: Headers, allowed_origins: tuple[str, ...]) -> bool:
    origins = headers.getlist("origin")
    if not origins:
        return True
    return len(origins) == 1 and origins[0] in allowed_origins


def _mcp_route_metadata(payload: JsonValue) -> tuple[str | None, str | None]:
    if not isinstance(payload, dict):
        return None, None
    method = payload.get("method")
    if not isinstance(method, str):
        return None, None

    route_name: str | None = None
    params = payload.get("params")
    if isinstance(params, dict):
        field = "uri" if method == "resources/read" else "name"
        candidate = params.get(field)
        if method in {"tools/call", "resources/read", "prompts/get"} and isinstance(
            candidate, str
        ):
            route_name = candidate
    return method, route_name


def _routing_headers_match(headers: Headers, payload: JsonValue) -> bool:
    method_headers = headers.getlist("mcp-method")
    name_headers = headers.getlist("mcp-name")
    if len(method_headers) > 1 or len(name_headers) > 1:
        return False

    method, route_name = _mcp_route_metadata(payload)
    if method_headers and method_headers[0] != method:
        return False
    return not name_headers or name_headers[0] == route_name


def _authorization_header(headers: Headers) -> str | None:
    values = headers.getlist("authorization")
    return values[0] if len(values) == 1 else None


def _connection_header_names(headers: Headers) -> set[str]:
    connection_value = headers.get("connection", "")
    return {
        token.strip().lower() for token in connection_value.split(",") if token.strip()
    }


def _request_headers(
    headers: Headers,
    *,
    upstream_bearer_token: str | None,
    allowed_header_names: tuple[str, ...],
) -> list[tuple[bytes, bytes]]:
    excluded = (
        _HOP_BY_HOP_HEADERS | _REQUEST_ONLY_HEADERS | _connection_header_names(headers)
    )
    forwarded = [
        (name, value)
        for name, value in headers.raw
        if (
            (decoded_name := name.decode("latin-1").lower()) in allowed_header_names
            and decoded_name not in excluded
        )
    ]
    if upstream_bearer_token:
        forwarded.append(
            (b"authorization", f"Bearer {upstream_bearer_token}".encode("latin-1"))
        )
    return forwarded


def _response_headers(response: httpx.Response) -> list[tuple[bytes, bytes]]:
    headers = Headers(raw=list(response.headers.raw))
    excluded = _HOP_BY_HOP_HEADERS | _connection_header_names(headers)
    return [
        (name, value)
        for name, value in response.headers.raw
        if name.decode("latin-1").lower() not in excluded
    ]


async def _proxy_request(
    request: Request,
    *,
    body: bytes,
    client: httpx.AsyncClient,
    target_url: str,
    upstream_bearer_token: str | None = None,
    forwarded_request_headers: tuple[str, ...] = _DEFAULT_FORWARDED_REQUEST_HEADERS,
) -> Response:
    upstream_request = client.build_request(
        "POST",
        target_url,
        content=body,
        headers=_request_headers(
            request.headers,
            upstream_bearer_token=upstream_bearer_token,
            allowed_header_names=forwarded_request_headers,
        ),
        params=list(request.query_params.multi_items()),
    )
    upstream_response = await client.send(upstream_request, stream=True)
    if upstream_response.is_stream_consumed:
        raw_content = upstream_response.content
        await upstream_response.aclose()
        response = Response(
            content=raw_content,
            status_code=upstream_response.status_code,
        )
        response.raw_headers = _response_headers(upstream_response)
        return response

    async def stream_upstream() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream_response.aiter_raw():
                yield chunk
        finally:
            await upstream_response.aclose()

    response = StreamingResponse(
        stream_upstream(),
        status_code=upstream_response.status_code,
    )
    response.raw_headers = _response_headers(upstream_response)
    return response


async def _monitor_audit_integrity(
    audit_log: HashChainAuditLog,
    *,
    interval_seconds: float,
) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await audit_log.verify()
        except AuditLogError:
            logger.critical("periodic_audit_integrity_check_failed", exc_info=True)
            return


def _rpc_error(
    payload: JsonValue | None,
    *,
    code: int,
    message: str,
    status_code: int,
) -> JSONResponse:
    request_id: JsonValue = None
    if isinstance(payload, dict):
        candidate = payload.get("id")
        if candidate is None or (
            isinstance(candidate, (str, int, float)) and not isinstance(candidate, bool)
        ):
            request_id = candidate

    return JSONResponse(
        status_code=status_code,
        content={
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message},
        },
    )


def _compliance_json_response(
    report: Mapping[str, object],
    *,
    status_code: int = 200,
) -> JSONResponse:
    report_id = report.get("report_id", "unknown")
    return JSONResponse(
        content=report,
        status_code=status_code,
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": (
                f'attachment; filename="mcp-compliance-{report_id}.json"'
            ),
            "X-Content-Type-Options": "nosniff",
        },
    )


def _release_compliance_slot_when_done(
    task: asyncio.Task[object], semaphore: asyncio.Semaphore
) -> None:
    semaphore.release()
    with suppress(asyncio.CancelledError, Exception):
        task.exception()


def create_app(
    settings: Settings | None = None,
    *,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    resolved_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        identity_verifier = JwtIdentityVerifier(
            resolved_settings.identity_jwt_secret.get_secret_value(),
            issuer=resolved_settings.identity_jwt_issuer,
            audience=resolved_settings.identity_jwt_audience,
            clock_skew_seconds=resolved_settings.identity_jwt_clock_skew_seconds,
        )
        policy_engine = await asyncio.to_thread(
            PolicyEngine.from_file,
            resolved_settings.policy_file_path,
            rate_limit_db_path=resolved_settings.rate_limit_db_path,
        )
        audit_log = HashChainAuditLog(
            resolved_settings.audit_log_path,
            lock_timeout_seconds=resolved_settings.audit_lock_timeout_seconds,
            max_bytes=resolved_settings.audit_max_bytes,
            max_event_bytes=resolved_settings.audit_max_event_bytes,
            trusted_checkpoint_count=(resolved_settings.audit_trusted_checkpoint_count),
            trusted_checkpoint_head=resolved_settings.audit_trusted_checkpoint_head,
        )
        await audit_log.verify()

        async with httpx.AsyncClient(
            timeout=resolved_settings.upstream_timeout_seconds,
            transport=upstream_transport,
            follow_redirects=False,
        ) as client:
            application.state.audit_log = audit_log
            application.state.policy_engine = policy_engine
            application.state.identity_verifier = identity_verifier
            application.state.http_client = client
            application.state.process_started_at = datetime.now(timezone.utc)
            application.state.process_started_monotonic = time.monotonic()
            application.state.compliance_export_semaphore = asyncio.Semaphore(
                resolved_settings.compliance_export_max_concurrency
            )
            integrity_monitor = asyncio.create_task(
                _monitor_audit_integrity(
                    audit_log,
                    interval_seconds=resolved_settings.audit_verify_interval_seconds,
                ),
                name="audit-integrity-monitor",
            )
            try:
                yield
            finally:
                integrity_monitor.cancel()
                with suppress(asyncio.CancelledError):
                    await integrity_monitor

    docs_url = "/docs" if resolved_settings.expose_api_docs else None
    application = FastAPI(
        title="MCP Audit Proxy",
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url="/redoc" if resolved_settings.expose_api_docs else None,
        openapi_url="/openapi.json" if resolved_settings.expose_api_docs else None,
    )

    @application.post("/mcp/rpc")
    async def mcp_rpc(request: Request) -> Response:
        if not _origin_is_allowed(request.headers, resolved_settings.allowed_origins):
            logger.warning("mcp_origin_rejected")
            return _rpc_error(
                None,
                code=ORIGIN_REJECTED_ERROR_CODE,
                message="Origin is not allowed",
                status_code=403,
            )

        try:
            body = await _read_limited_body(
                request, resolved_settings.max_request_body_bytes
            )
        except RequestBodyTooLargeError:
            return _rpc_error(
                None,
                code=REQUEST_TOO_LARGE_ERROR_CODE,
                message="Request body exceeds the configured limit",
                status_code=413,
            )

        try:
            payload = _parse_json(body)
        except JsonPayloadError:
            return _rpc_error(
                None,
                code=-32700,
                message="Parse error",
                status_code=400,
            )

        if not _routing_headers_match(request.headers, payload):
            logger.warning("mcp_routing_metadata_mismatch")
            return _rpc_error(
                payload,
                code=ROUTING_METADATA_ERROR_CODE,
                message="MCP routing headers do not match the request body",
                status_code=400,
            )

        if isinstance(payload, list):
            batched_tool_calls = [
                details
                for item in payload
                if (details := _tool_call_details(item)) is not None
            ]
            if batched_tool_calls:
                try:
                    identity = cast(
                        JwtIdentityVerifier, request.app.state.identity_verifier
                    ).verify_authorization_header(
                        _authorization_header(request.headers)
                    )
                    batch_agent_id = identity.agent_id
                except AuthenticationError:
                    batch_agent_id = UNKNOWN_AGENT_ID

                tool_names = [name for name, _ in batched_tool_calls]
                batch_summary: dict[str, JsonValue] = {
                    "tool_call_count": len(tool_names),
                    "tool_names": tool_names[:20],
                    "tool_names_truncated": len(tool_names) > 20,
                }
                try:
                    await cast(HashChainAuditLog, request.app.state.audit_log).append(
                        agent_id=batch_agent_id,
                        tool_name=BATCH_TOOL_NAME,
                        input_params=batch_summary,
                        status=AUDIT_STATUS_BLOCKED,
                    )
                except AuditLogError:
                    logger.exception("rejected_batch_audit_failed")
                    return _rpc_error(
                        None,
                        code=-32001,
                        message="Audit log unavailable; batch was not forwarded",
                        status_code=503,
                    )
            logger.warning("jsonrpc_batch_rejected")
            return _rpc_error(
                None,
                code=-32600,
                message="JSON-RPC batch requests are not supported",
                status_code=400,
            )

        tool_call = _tool_call_details(payload)

        if tool_call is not None:
            tool_name, input_params = tool_call
            audit_log = cast(HashChainAuditLog, request.app.state.audit_log)
            try:
                identity = cast(
                    JwtIdentityVerifier, request.app.state.identity_verifier
                ).verify_authorization_header(_authorization_header(request.headers))
            except AuthenticationError:
                try:
                    await audit_log.append(
                        agent_id=UNKNOWN_AGENT_ID,
                        tool_name=tool_name,
                        input_params=input_params,
                        status=AUDIT_STATUS_BLOCKED,
                    )
                except AuditLogError:
                    logger.exception("authentication_failure_audit_failed")
                    return _rpc_error(
                        payload,
                        code=-32001,
                        message="Audit log unavailable; tool call was not forwarded",
                        status_code=503,
                    )
                logger.warning("tool_call_authentication_failed")
                return _rpc_error(
                    payload,
                    code=SECURITY_POLICY_ERROR_CODE,
                    message="Security Policy Violation",
                    status_code=401,
                )

            agent_id = identity.agent_id
            if not _is_valid_tool_call(tool_name, input_params):
                try:
                    await audit_log.append(
                        agent_id=agent_id,
                        tool_name=tool_name,
                        input_params=input_params,
                        status=AUDIT_STATUS_BLOCKED,
                    )
                except AuditLogError:
                    logger.exception("invalid_tool_call_audit_failed")
                    return _rpc_error(
                        payload,
                        code=-32001,
                        message="Audit log unavailable; tool call was not forwarded",
                        status_code=503,
                    )
                return _rpc_error(
                    payload,
                    code=-32602,
                    message="Invalid params",
                    status_code=400,
                )

            try:
                policy_decision = await cast(
                    PolicyEngine, request.app.state.policy_engine
                ).authorize(
                    agent_id=agent_id,
                    agent_role=identity.agent_role,
                    tool_name=tool_name,
                )
            except PolicyConfigurationError:
                logger.exception("security_policy_backend_failed")
                try:
                    await audit_log.append(
                        agent_id=agent_id,
                        tool_name=tool_name,
                        input_params=input_params,
                        status=AUDIT_STATUS_BLOCKED,
                    )
                except AuditLogError:
                    logger.exception("policy_backend_failure_audit_failed")
                return _rpc_error(
                    payload,
                    code=-32004,
                    message="Security policy service is unavailable",
                    status_code=503,
                )

            if not policy_decision.allowed:
                try:
                    await audit_log.append(
                        agent_id=agent_id,
                        tool_name=tool_name,
                        input_params=input_params,
                        status=AUDIT_STATUS_BLOCKED,
                    )
                except AuditLogError:
                    logger.exception(
                        "blocked_call_audit_failed",
                        extra={"mcp_method": AUDITED_METHOD, "tool_name": tool_name},
                    )
                    return _rpc_error(
                        payload,
                        code=-32001,
                        message="Audit log unavailable; tool call was not forwarded",
                        status_code=503,
                    )

                logger.warning(
                    "security_policy_violation",
                    extra={
                        "mcp_method": AUDITED_METHOD,
                        "tool_name": tool_name,
                        "policy_reason": policy_decision.reason,
                    },
                )
                return _rpc_error(
                    payload,
                    code=SECURITY_POLICY_ERROR_CODE,
                    message="Security Policy Violation",
                    status_code=403,
                )

            try:
                await audit_log.append(
                    agent_id=agent_id,
                    tool_name=tool_name,
                    input_params=input_params,
                    status=AUDIT_STATUS_ALLOWED,
                )
            except AuditLogError:
                logger.exception(
                    "audit_append_failed",
                    extra={"mcp_method": AUDITED_METHOD, "tool_name": tool_name},
                )
                return _rpc_error(
                    payload,
                    code=-32001,
                    message="Audit log unavailable; tool call was not forwarded",
                    status_code=503,
                )

        elif resolved_settings.require_mcp_authentication:
            try:
                cast(
                    JwtIdentityVerifier, request.app.state.identity_verifier
                ).verify_authorization_header(_authorization_header(request.headers))
            except AuthenticationError:
                logger.warning("mcp_request_authentication_failed")
                return _rpc_error(
                    payload,
                    code=SECURITY_POLICY_ERROR_CODE,
                    message="Authentication required",
                    status_code=401,
                )

        try:
            return await _proxy_request(
                request,
                body=body,
                client=cast(httpx.AsyncClient, request.app.state.http_client),
                target_url=str(resolved_settings.mcp_server_url),
                upstream_bearer_token=(
                    resolved_settings.mcp_upstream_bearer_token.get_secret_value()
                    or None
                ),
                forwarded_request_headers=resolved_settings.forwarded_request_headers,
            )
        except httpx.TimeoutException:
            logger.warning("mcp_upstream_timeout")
            return _rpc_error(
                payload,
                code=-32002,
                message="Upstream MCP server timed out",
                status_code=504,
            )
        except httpx.RequestError:
            logger.exception("mcp_upstream_request_failed")
            return _rpc_error(
                payload,
                code=-32003,
                message="Upstream MCP server is unavailable",
                status_code=502,
            )

    @application.get("/api/v1/compliance/export")
    async def compliance_export(
        request: Request,
        start: datetime,
        end: datetime,
    ) -> Response:
        verifier = cast(JwtIdentityVerifier, request.app.state.identity_verifier)
        try:
            identity = verifier.verify_authorization_header(
                _authorization_header(request.headers)
            )
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=401,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        if identity.agent_role not in resolved_settings.compliance_export_roles:
            raise HTTPException(status_code=403, detail="Auditor role required")
        if start.tzinfo is None or start.utcoffset() is None:
            raise HTTPException(
                status_code=422,
                detail="start must include a timezone offset",
            )
        if end.tzinfo is None or end.utcoffset() is None:
            raise HTTPException(
                status_code=422,
                detail="end must include a timezone offset",
            )
        if start >= end:
            raise HTTPException(
                status_code=422, detail="start must be earlier than end"
            )

        process_started_at = cast(datetime, request.app.state.process_started_at)
        uptime_seconds = time.monotonic() - cast(
            float, request.app.state.process_started_monotonic
        )
        semaphore = cast(
            asyncio.Semaphore, request.app.state.compliance_export_semaphore
        )
        try:
            await asyncio.wait_for(
                semaphore.acquire(),
                timeout=resolved_settings.compliance_export_wait_timeout_seconds,
            )
        except TimeoutError as exc:
            raise HTTPException(
                status_code=429,
                detail="Compliance export capacity is busy",
                headers={"Retry-After": "1"},
            ) from exc

        release_semaphore = True
        try:
            await cast(
                HashChainAuditLog, request.app.state.audit_log
            ).assert_continuity()
            export_task = asyncio.create_task(
                asyncio.to_thread(
                    generate_compliance_report,
                    audit_log_path=resolved_settings.audit_log_path,
                    period_start=start,
                    period_end=end,
                    process_started_at=process_started_at,
                    process_uptime_seconds=uptime_seconds,
                    system_id=resolved_settings.compliance_system_id,
                    annex_iii_category=(resolved_settings.eu_ai_act_annex_iii_category),
                    trusted_checkpoint_count=(
                        resolved_settings.audit_trusted_checkpoint_count
                    ),
                    trusted_checkpoint_head=(
                        resolved_settings.audit_trusted_checkpoint_head
                    ),
                    lock_timeout_seconds=(resolved_settings.audit_lock_timeout_seconds),
                ),
                name="compliance-export",
            )
            try:
                report = await asyncio.shield(export_task)
            except asyncio.CancelledError:
                release_semaphore = False
                export_task.add_done_callback(
                    lambda task: _release_compliance_slot_when_done(task, semaphore)
                )
                raise
            return _compliance_json_response(report)
        except (
            AuditLogError,
            ChainVerificationError,
            ComplianceDataError,
        ) as exc:
            logger.exception("compliance_export_integrity_failed")
            failure_report = generate_integrity_failure_report(
                error=exc,
                period_start=start,
                period_end=end,
                process_started_at=process_started_at,
                process_uptime_seconds=uptime_seconds,
                system_id=resolved_settings.compliance_system_id,
            )
            return _compliance_json_response(failure_report, status_code=409)
        except ChainAccessError as exc:
            logger.exception("compliance_export_evidence_unavailable")
            raise HTTPException(
                status_code=503,
                detail="Audit evidence is temporarily unavailable",
            ) from exc
        finally:
            if release_semaphore:
                semaphore.release()

    return application


app = create_app()
