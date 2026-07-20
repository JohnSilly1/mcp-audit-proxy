from __future__ import annotations

import argparse
import errno
import hashlib
import hmac
import json
import math
import os
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import BinaryIO, Final, TypeAlias, cast

GENESIS_HASH: Final = "0" * 64
_ALLOWED_STATUSES: Final = frozenset({"ALLOWED", "BLOCKED"})
_LOCK_RETRY_SECONDS: Final = 0.05
_LEGACY_FIELDS: Final = frozenset(
    {
        "Timestamp",
        "Agent_ID",
        "Tool_Name",
        "Input_Params",
        "Previous_Hash",
        "Current_Hash",
    }
)
_CURRENT_FIELDS: Final = _LEGACY_FIELDS | {"STATUS"}

JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
BlockVisitor: TypeAlias = Callable[[int, Mapping[str, JsonValue]], None]


class ChainVerificationError(RuntimeError):
    """A precise audit record or external checkpoint mismatch was detected."""

    def __init__(
        self,
        record_index: int,
        reason: str,
        *,
        line_number: int | None = None,
    ) -> None:
        self.record_index = record_index
        self.line_number = line_number
        self.reason = reason
        location = f"record index {record_index}"
        if line_number is not None:
            location += f" (line {line_number})"
        super().__init__(f"Audit chain verification failed at {location}: {reason}")


class ChainAccessError(RuntimeError):
    """The audit evidence could not be read or locked safely."""


@dataclass(frozen=True, slots=True)
class ChainVerificationResult:
    valid: bool
    verified_records: int
    chain_head_sha256: str
    file_size_bytes: int
    first_timestamp: str | None
    last_timestamp: str | None
    trusted_checkpoint_verified: bool


class _SharedFileLock:
    def __init__(self, handle: BinaryIO) -> None:
        self._handle = handle

    def acquire_nonblocking(self) -> None:
        self._handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(self._handle.fileno(), msvcrt.LK_NBRLCK, 1)
            return

        import fcntl

        fcntl.flock(self._handle.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)

    def release(self) -> None:
        self._handle.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
            return

        import fcntl

        fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)


@contextmanager
def _shared_file_lock(handle: BinaryIO, timeout_seconds: float) -> Iterator[None]:
    lock = _SharedFileLock(handle)
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            lock.acquire_nonblocking()
            break
        except OSError as exc:
            if exc.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                raise ChainAccessError("Failed to acquire the audit log lock") from exc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ChainAccessError(
                    "Timed out waiting for the audit log lock"
                ) from exc
            time.sleep(min(_LOCK_RETRY_SECONDS, remaining))

    try:
        yield
    finally:
        try:
            lock.release()
        except OSError as exc:
            raise ChainAccessError("Failed to release the audit log lock") from exc


def verify_chain(
    path: Path | str = Path("audit_secure.log"),
    *,
    expected_head: str | None = None,
    expected_count: int | None = None,
    trusted_checkpoint_head: str | None = None,
    trusted_checkpoint_count: int | None = None,
    lock_timeout_seconds: float = 30.0,
    visitor: BlockVisitor | None = None,
) -> ChainVerificationResult:
    """Verify every record and optionally compare against an external checkpoint.

    An expected head and count are needed to prove that a valid suffix was not
    removed. They can be taken from a previously exported compliance report.
    """

    _validate_verification_options(
        expected_head=expected_head,
        expected_count=expected_count,
        trusted_checkpoint_head=trusted_checkpoint_head,
        trusted_checkpoint_count=trusted_checkpoint_count,
    )

    log_path = Path(path)
    try:
        handle = log_path.open("rb", buffering=0)
    except OSError as exc:
        raise ChainAccessError(f"Cannot open audit log: {log_path}") from exc

    with handle, _shared_file_lock(handle, lock_timeout_seconds):
        file_size = os.fstat(handle.fileno()).st_size
        previous_hash = GENESIS_HASH
        record_count = 0
        first_timestamp: str | None = None
        last_timestamp: str | None = None
        checkpoint_verified = trusted_checkpoint_count is None

        if trusted_checkpoint_count == 0:
            if not hmac.compare_digest(
                GENESIS_HASH, cast(str, trusted_checkpoint_head)
            ):
                raise ChainVerificationError(
                    0,
                    "genesis does not match the trusted checkpoint",
                )
            checkpoint_verified = True

        for line_number, raw_line in enumerate(handle, start=1):
            record_index = record_count
            line = raw_line.rstrip(b"\r\n")
            if not line:
                raise ChainVerificationError(
                    record_index,
                    "empty audit record",
                    line_number=line_number,
                )

            block = _decode_block(
                line,
                record_index=record_index,
                line_number=line_number,
            )
            if block["Previous_Hash"] != previous_hash:
                raise ChainVerificationError(
                    record_index,
                    "Previous_Hash does not match the preceding record",
                    line_number=line_number,
                )

            actual_hash = cast(str, block["Current_Hash"])
            expected_hash = _calculate_hash(block, record_index=record_index)
            if not hmac.compare_digest(actual_hash, expected_hash):
                raise ChainVerificationError(
                    record_index,
                    "Current_Hash does not match the record contents",
                    line_number=line_number,
                )

            timestamp = cast(str, block["Timestamp"])
            first_timestamp = first_timestamp or timestamp
            last_timestamp = timestamp
            if visitor is not None:
                visitor(record_index, block)
            previous_hash = actual_hash
            record_count += 1

            if record_count == trusted_checkpoint_count:
                if not hmac.compare_digest(
                    previous_hash, cast(str, trusted_checkpoint_head)
                ):
                    raise ChainVerificationError(
                        record_count - 1,
                        "chain prefix does not match the trusted checkpoint",
                        line_number=line_number,
                    )
                checkpoint_verified = True

        if not checkpoint_verified:
            raise ChainVerificationError(
                record_count,
                "audit chain is shorter than the trusted checkpoint",
            )

        if expected_count is not None and record_count != expected_count:
            mismatch_index = min(record_count, expected_count)
            raise ChainVerificationError(
                mismatch_index,
                f"record count is {record_count}, expected {expected_count}",
            )
        if expected_head is not None and not hmac.compare_digest(
            previous_hash, expected_head
        ):
            raise ChainVerificationError(
                max(0, record_count - 1),
                "chain head does not match the external checkpoint",
            )

        return ChainVerificationResult(
            valid=True,
            verified_records=record_count,
            chain_head_sha256=previous_hash,
            file_size_bytes=file_size,
            first_timestamp=first_timestamp,
            last_timestamp=last_timestamp,
            trusted_checkpoint_verified=checkpoint_verified,
        )


def _decode_block(
    raw_line: bytes,
    *,
    record_index: int,
    line_number: int,
) -> dict[str, JsonValue]:
    try:
        value = json.loads(
            raw_line,
            object_pairs_hook=lambda pairs: _unique_object(
                pairs, record_index=record_index, line_number=line_number
            ),
            parse_constant=lambda constant: _reject_constant(
                constant, record_index=record_index, line_number=line_number
            ),
            parse_float=lambda number: _parse_finite_float(
                number, record_index=record_index, line_number=line_number
            ),
        )
    except ChainVerificationError:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ChainVerificationError(
            record_index,
            "record is not strict JSON",
            line_number=line_number,
        ) from exc

    if not isinstance(value, dict):
        raise ChainVerificationError(
            record_index,
            "record is not a JSON object",
            line_number=line_number,
        )
    fields = frozenset(value)
    if fields not in {_LEGACY_FIELDS, _CURRENT_FIELDS}:
        raise ChainVerificationError(
            record_index,
            "record fields do not match a supported audit schema",
            line_number=line_number,
        )

    for field in (
        "Timestamp",
        "Agent_ID",
        "Tool_Name",
        "Previous_Hash",
        "Current_Hash",
    ):
        if not isinstance(value[field], str):
            raise ChainVerificationError(
                record_index,
                f"{field} must be a string",
                line_number=line_number,
            )

    for field in ("Previous_Hash", "Current_Hash"):
        digest = cast(str, value[field])
        if not _is_sha256_digest(digest):
            raise ChainVerificationError(
                record_index,
                f"{field} must be a lowercase SHA-256 digest",
                line_number=line_number,
            )

    if "STATUS" in value:
        status = value["STATUS"]
        if not isinstance(status, str) or status not in _ALLOWED_STATUSES:
            raise ChainVerificationError(
                record_index,
                "STATUS must be ALLOWED or BLOCKED",
                line_number=line_number,
            )
    return cast(dict[str, JsonValue], value)


def _calculate_hash(block: Mapping[str, JsonValue], *, record_index: int) -> str:
    values = [
        block["Timestamp"],
        block["Agent_ID"],
        block["Tool_Name"],
        block["Input_Params"],
        block["Previous_Hash"],
    ]
    if "STATUS" in block:
        values.append(block["STATUS"])
    try:
        canonical = json.dumps(
            values,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ChainVerificationError(
            record_index,
            "record contains values that cannot be hashed canonically",
        ) from exc
    return hashlib.sha256(canonical).hexdigest()


def _unique_object(
    pairs: list[tuple[str, JsonValue]],
    *,
    record_index: int,
    line_number: int,
) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    for key, value in pairs:
        if key in result:
            raise ChainVerificationError(
                record_index,
                f"duplicate JSON key {key!r}",
                line_number=line_number,
            )
        result[key] = value
    return result


def _reject_constant(
    value: str,
    *,
    record_index: int,
    line_number: int,
) -> None:
    raise ChainVerificationError(
        record_index,
        f"non-finite JSON number {value}",
        line_number=line_number,
    )


def _parse_finite_float(
    value: str,
    *,
    record_index: int,
    line_number: int,
) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ChainVerificationError(
            record_index,
            "JSON number is outside the finite range",
            line_number=line_number,
        )
    return number


def _is_sha256_digest(value: str) -> bool:
    return len(value) == 64 and all(
        character in "0123456789abcdef" for character in value
    )


def _validate_verification_options(
    *,
    expected_head: str | None,
    expected_count: int | None,
    trusted_checkpoint_head: str | None,
    trusted_checkpoint_count: int | None,
) -> None:
    if expected_count is not None and expected_count < 0:
        raise ValueError("expected_count cannot be negative")
    if expected_head is not None and not _is_sha256_digest(expected_head):
        raise ValueError("expected_head must be a lowercase SHA-256 digest")
    if (trusted_checkpoint_count is None) != (trusted_checkpoint_head is None):
        raise ValueError("trusted checkpoint count and head must be supplied together")
    if trusted_checkpoint_count is not None and trusted_checkpoint_count < 0:
        raise ValueError("trusted_checkpoint_count cannot be negative")
    if trusted_checkpoint_head is not None and not _is_sha256_digest(
        trusted_checkpoint_head
    ):
        raise ValueError("trusted_checkpoint_head must be a lowercase SHA-256 digest")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify every SHA-256 link in an MCP audit log."
    )
    parser.add_argument("path", nargs="?", default="audit_secure.log")
    parser.add_argument("--expected-head", help="Trusted SHA-256 chain head")
    parser.add_argument("--expected-count", type=int, help="Trusted record count")
    parser.add_argument(
        "--trusted-checkpoint-head",
        help="Trusted historical SHA-256 head; later records are allowed",
    )
    parser.add_argument(
        "--trusted-checkpoint-count",
        type=int,
        help="Record count belonging to the trusted historical head",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _build_parser().parse_args(argv)
    result = verify_chain(
        arguments.path,
        expected_head=arguments.expected_head,
        expected_count=arguments.expected_count,
        trusted_checkpoint_head=arguments.trusted_checkpoint_head,
        trusted_checkpoint_count=arguments.trusted_checkpoint_count,
    )
    print(json.dumps(asdict(result), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
