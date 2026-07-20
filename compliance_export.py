from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TypeAlias, cast
from uuid import uuid4

from verify_chain import JsonValue, verify_chain

ReportValue: TypeAlias = (
    None | bool | int | float | str | list["ReportValue"] | dict[str, "ReportValue"]
)


class ComplianceDataError(RuntimeError):
    """A cryptographically valid record cannot be used as compliance evidence."""

    def __init__(self, record_index: int, reason: str) -> None:
        self.record_index = record_index
        self.reason = reason
        super().__init__(
            f"Invalid compliance data at record index {record_index}: {reason}"
        )


@dataclass(slots=True)
class _PeriodMetrics:
    checked_tool_calls: int = 0
    allowed_tool_calls: int = 0
    blocked_security_events: int = 0
    legacy_status_unspecified: int = 0
    first_event_at: datetime | None = None
    last_event_at: datetime | None = None


def generate_compliance_report(
    *,
    audit_log_path: Path,
    period_start: datetime,
    period_end: datetime,
    process_started_at: datetime,
    process_uptime_seconds: float,
    system_id: str,
    annex_iii_category: str | None,
    trusted_checkpoint_head: str | None = None,
    trusted_checkpoint_count: int | None = None,
    lock_timeout_seconds: float = 30.0,
) -> dict[str, ReportValue]:
    """Verify the complete chain and aggregate trusted events in a UTC period."""

    start = _require_aware_utc(period_start, field="period_start")
    end = _require_aware_utc(period_end, field="period_end")
    process_start = _require_aware_utc(process_started_at, field="process_started_at")
    if start >= end:
        raise ValueError("period_start must be earlier than period_end")
    if process_uptime_seconds < 0:
        raise ValueError("process_uptime_seconds cannot be negative")

    generated_at = datetime.now(timezone.utc)
    metrics = _PeriodMetrics()
    tools: Counter[str] = Counter()

    def aggregate(record_index: int, block: Mapping[str, JsonValue]) -> None:
        event_time = _parse_record_timestamp(block["Timestamp"], record_index)
        if not start <= event_time < end:
            return

        metrics.checked_tool_calls += 1
        status = block.get("STATUS")
        if status == "BLOCKED":
            metrics.blocked_security_events += 1
        elif status == "ALLOWED":
            metrics.allowed_tool_calls += 1
        else:
            metrics.legacy_status_unspecified += 1

        tool_name = cast(str, block["Tool_Name"])
        tools[tool_name] += 1
        if metrics.first_event_at is None or event_time < metrics.first_event_at:
            metrics.first_event_at = event_time
        if metrics.last_event_at is None or event_time > metrics.last_event_at:
            metrics.last_event_at = event_time

    verification = verify_chain(
        audit_log_path,
        trusted_checkpoint_head=trusted_checkpoint_head,
        trusted_checkpoint_count=trusted_checkpoint_count,
        lock_timeout_seconds=lock_timeout_seconds,
        visitor=aggregate,
    )

    observed_start = max(start, process_start)
    observed_end = min(end, generated_at)
    observed_uptime = max(0.0, (observed_end - observed_start).total_seconds())
    classification = annex_iii_category or "NOT_ASSESSED"

    return {
        "report_schema": "mcp-compliance-evidence/v1",
        "report_id": str(uuid4()),
        "generated_at": _iso_utc(generated_at),
        "system": {
            "system_id": system_id,
            "component": "MCP policy enforcement and tamper-evident audit proxy",
            "process_started_at": _iso_utc(process_start),
            "total_process_uptime_seconds": round(process_uptime_seconds, 6),
            "uptime_scope": "current_worker_process",
        },
        "reporting_period": {
            "start_inclusive": _iso_utc(start),
            "end_exclusive": _iso_utc(end),
            "timezone": "UTC",
            "observed_process_uptime_seconds": round(observed_uptime, 6),
        },
        "metrics": {
            "checked_tool_calls": metrics.checked_tool_calls,
            "allowed_tool_calls": metrics.allowed_tool_calls,
            "blocked_security_events": metrics.blocked_security_events,
            "legacy_status_unspecified": metrics.legacy_status_unspecified,
            "first_event_at": (
                _iso_utc(metrics.first_event_at) if metrics.first_event_at else None
            ),
            "last_event_at": (
                _iso_utc(metrics.last_event_at) if metrics.last_event_at else None
            ),
            "tool_call_counts": dict(sorted(tools.items())),
        },
        "integrity": {
            "status": "VALID",
            "algorithm": "SHA-256",
            "genesis_previous_hash": "0" * 64,
            "verified_records_entire_chain": verification.verified_records,
            "chain_head_sha256": verification.chain_head_sha256,
            "audit_file_size_bytes": verification.file_size_bytes,
            "first_record_timestamp": verification.first_timestamp,
            "last_record_timestamp": verification.last_timestamp,
            "trusted_checkpoint_configured": trusted_checkpoint_count is not None,
            "trusted_checkpoint_verified": verification.trusted_checkpoint_verified,
            "checkpoint_usage": (
                "Persist verified_records_entire_chain and chain_head_sha256 outside "
                "the proxy to detect later suffix truncation."
            ),
        },
        "regulatory_evidence": {
            "eu_ai_act": {
                "regulation": "Regulation (EU) 2024/1689",
                "annex_iii_classification": classification,
                "classification_status": (
                    "DECLARED_BY_OPERATOR" if annex_iii_category else "NOT_ASSESSED"
                ),
                "article_12_record_keeping": {
                    "automatic_event_logging": True,
                    "traceability_evidence": (
                        "hash-chain verification and event metrics"
                    ),
                    "integrity_status": "VALID",
                },
                "retention_compliance_status": "NOT_EVALUATED_BY_THIS_REPORT",
            },
            "iso_iec_42001_2023": {
                "evidence_scope": [
                    "operational traceability",
                    "monitoring evidence",
                    "security policy enforcement metrics",
                    "integrity verification",
                ],
                "certification_claim": False,
                "assessment_status": "SUPPORTING_EVIDENCE_ONLY",
            },
        },
        "limitations": [
            "This report is technical evidence and is not a legal opinion.",
            "This report alone does not establish EU AI Act conformity.",
            "This report alone does not establish ISO/IEC 42001 certification.",
            (
                "Annex III classification depends on the system's intended purpose "
                "and use context."
            ),
        ],
    }


def generate_integrity_failure_report(
    *,
    error: Exception,
    period_start: datetime,
    period_end: datetime,
    process_started_at: datetime,
    process_uptime_seconds: float,
    system_id: str,
) -> dict[str, ReportValue]:
    """Return an explicit untrusted report when evidence verification fails."""

    record_index = getattr(error, "record_index", None)
    reason = getattr(error, "reason", "runtime audit continuity check failed")
    if not isinstance(reason, str):
        reason = "runtime audit continuity check failed"
    return {
        "report_schema": "mcp-compliance-evidence/v1",
        "report_id": str(uuid4()),
        "generated_at": _iso_utc(datetime.now(timezone.utc)),
        "system": {
            "system_id": system_id,
            "process_started_at": _iso_utc(process_started_at),
            "total_process_uptime_seconds": round(process_uptime_seconds, 6),
            "uptime_scope": "current_worker_process",
        },
        "reporting_period": {
            "start_inclusive": _iso_utc(period_start),
            "end_exclusive": _iso_utc(period_end),
            "timezone": "UTC",
        },
        "metrics": {
            "status": "UNAVAILABLE_UNTRUSTED_AUDIT_DATA",
        },
        "integrity": {
            "status": "INVALID",
            "first_invalid_record_index": record_index,
            "reason": reason,
        },
        "regulatory_evidence": {
            "eu_ai_act": {"evidence_status": "FAILED_INTEGRITY_CHECK"},
            "iso_iec_42001_2023": {
                "certification_claim": False,
                "assessment_status": "EVIDENCE_UNAVAILABLE",
            },
        },
        "limitations": [
            "Metrics were not generated because the source audit evidence is untrusted."
        ],
    }


def _parse_record_timestamp(value: JsonValue, record_index: int) -> datetime:
    if not isinstance(value, str):
        raise ComplianceDataError(record_index, "Timestamp is not a string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ComplianceDataError(record_index, "Timestamp is not ISO 8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ComplianceDataError(record_index, "Timestamp has no UTC offset")
    return parsed.astimezone(timezone.utc)


def _require_aware_utc(value: datetime, *, field: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must include a timezone offset")
    return value.astimezone(timezone.utc)


def _iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
