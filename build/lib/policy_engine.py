from __future__ import annotations

import asyncio
import json
import math
import os
import sqlite3
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

_RATE_WINDOW_SECONDS: Final = 60.0
_TOOL_NAME_CHARACTERS: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-"
)


class PolicyConfigurationError(RuntimeError):
    """The policy file is missing, unreadable, or structurally invalid."""


@dataclass(frozen=True, slots=True)
class PolicyRule:
    agent_role: str
    allowed_tools: frozenset[str]
    denied_tools: frozenset[str]
    max_rate_per_minute: int


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    reason: str


class PolicyEngine:
    """Authorize tool calls with a local or SQLite-backed sliding window."""

    def __init__(
        self,
        rules_by_role: Mapping[str, PolicyRule],
        *,
        rate_limit_db_path: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not rules_by_role:
            raise PolicyConfigurationError("At least one policy rule is required")
        self._rules_by_role = dict(rules_by_role)
        self._rate_limit_db_path = rate_limit_db_path
        self._clock = clock
        self._calls_by_agent: dict[str, deque[float]] = {}
        self._rate_lock = asyncio.Lock()
        if rate_limit_db_path is not None:
            self._initialize_rate_limit_database()

    @classmethod
    def from_file(
        cls,
        path: Path,
        *,
        rate_limit_db_path: Path | None = None,
    ) -> PolicyEngine:
        """Load and strictly validate policies from a UTF-8 JSON file."""

        try:
            document = json.loads(
                path.read_text(encoding="utf-8"),
                object_pairs_hook=_unique_policy_object,
                parse_constant=_reject_policy_constant,
                parse_float=_parse_finite_policy_float,
            )
        except PolicyConfigurationError:
            raise
        except OSError as exc:
            raise PolicyConfigurationError(f"Cannot read policy file: {path}") from exc
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise PolicyConfigurationError(
                f"Policy file is not valid JSON: {path}"
            ) from exc

        if (
            not isinstance(document, dict)
            or set(document) != {"policies"}
            or not isinstance(document.get("policies"), list)
        ):
            raise PolicyConfigurationError(
                "Policy file must contain exactly one 'policies' list"
            )

        rules_by_role: dict[str, PolicyRule] = {}
        for index, raw_rule in enumerate(document["policies"]):
            rule = _parse_rule(raw_rule, index=index)
            if rule.agent_role in rules_by_role:
                raise PolicyConfigurationError(
                    f"Duplicate policy for agent_role {rule.agent_role!r}"
                )
            rules_by_role[rule.agent_role] = rule

        return cls(rules_by_role, rate_limit_db_path=rate_limit_db_path)

    async def authorize(
        self,
        *,
        agent_id: str,
        agent_role: str | None,
        tool_name: str,
    ) -> PolicyDecision:
        """Return an authorization decision and reserve rate capacity if allowed."""

        if not agent_id or agent_id == "unknown":
            return PolicyDecision(allowed=False, reason="missing_agent_id")

        normalized_role = agent_role.strip() if agent_role is not None else ""
        rule = self._rules_by_role.get(normalized_role)
        if rule is None:
            return PolicyDecision(allowed=False, reason="unknown_agent_role")

        now = self._clock()
        async with self._rate_lock:
            if self._rate_limit_db_path is not None:
                has_rate_capacity = await asyncio.to_thread(
                    self._consume_shared_rate_capacity,
                    agent_id,
                    rule.max_rate_per_minute,
                    now,
                )
            else:
                cutoff = now - _RATE_WINDOW_SECONDS
                timestamps = self._calls_by_agent.setdefault(agent_id, deque())
                while timestamps and timestamps[0] <= cutoff:
                    timestamps.popleft()

                has_rate_capacity = len(timestamps) < rule.max_rate_per_minute
                if has_rate_capacity:
                    timestamps.append(now)

        if not has_rate_capacity:
            return PolicyDecision(allowed=False, reason="rate_limit_exceeded")
        if tool_name in rule.denied_tools:
            return PolicyDecision(allowed=False, reason="tool_explicitly_denied")
        if tool_name not in rule.allowed_tools:
            return PolicyDecision(allowed=False, reason="tool_not_allowed")
        return PolicyDecision(allowed=True, reason="allowed")

    def _initialize_rate_limit_database(self) -> None:
        if self._rate_limit_db_path is None:
            return
        try:
            self._rate_limit_db_path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self._rate_limit_db_path, timeout=10)
            try:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rate_limit_calls (
                        agent_id TEXT NOT NULL,
                        called_at REAL NOT NULL
                    )
                    """
                )
                connection.execute(
                    """
                    CREATE INDEX IF NOT EXISTS rate_limit_calls_agent_time
                    ON rate_limit_calls (agent_id, called_at)
                    """
                )
                connection.execute(
                    """
                    CREATE INDEX IF NOT EXISTS rate_limit_calls_time
                    ON rate_limit_calls (called_at)
                    """
                )
                connection.commit()
            finally:
                connection.close()
            if os.name != "nt":
                self._rate_limit_db_path.chmod(0o600)
        except (OSError, sqlite3.Error) as exc:
            raise PolicyConfigurationError(
                "Cannot initialize the shared rate-limit database"
            ) from exc

    def _consume_shared_rate_capacity(
        self,
        agent_id: str,
        max_rate_per_minute: int,
        now: float,
    ) -> bool:
        if self._rate_limit_db_path is None:
            raise PolicyConfigurationError(
                "Shared rate-limit database is not configured"
            )

        cutoff = now - _RATE_WINDOW_SECONDS
        try:
            connection = sqlite3.connect(
                self._rate_limit_db_path,
                timeout=10,
                isolation_level=None,
            )
            try:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "DELETE FROM rate_limit_calls WHERE called_at <= ?", (cutoff,)
                )
                count = connection.execute(
                    """
                    SELECT COUNT(*)
                    FROM rate_limit_calls
                    WHERE agent_id = ? AND called_at > ?
                    """,
                    (agent_id, cutoff),
                ).fetchone()
                used_capacity = int(count[0]) if count is not None else 0
                if used_capacity >= max_rate_per_minute:
                    connection.commit()
                    return False

                connection.execute(
                    "INSERT INTO rate_limit_calls (agent_id, called_at) VALUES (?, ?)",
                    (agent_id, now),
                )
                connection.commit()
                return True
            except BaseException:
                connection.rollback()
                raise
            finally:
                connection.close()
        except sqlite3.Error as exc:
            raise PolicyConfigurationError(
                "Shared rate-limit database operation failed"
            ) from exc


def _unique_policy_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyConfigurationError(
                f"Policy JSON contains duplicate key {key!r}"
            )
        result[key] = value
    return result


def _reject_policy_constant(value: str) -> None:
    raise PolicyConfigurationError(f"Policy JSON contains non-finite number {value}")


def _parse_finite_policy_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise PolicyConfigurationError("Policy JSON number is outside the finite range")
    return number


def _parse_rule(raw_rule: object, *, index: int) -> PolicyRule:
    if not isinstance(raw_rule, dict):
        raise PolicyConfigurationError(f"Policy at index {index} must be an object")

    expected_fields = {
        "agent_role",
        "allowed_tools",
        "denied_tools",
        "max_rate_per_minute",
    }
    if set(raw_rule) != expected_fields:
        raise PolicyConfigurationError(
            f"Policy at index {index} must contain exactly: "
            + ", ".join(sorted(expected_fields))
        )

    agent_role = raw_rule["agent_role"]
    if not isinstance(agent_role, str) or not agent_role.strip():
        raise PolicyConfigurationError(
            f"agent_role at policy index {index} must be a non-empty string"
        )
    if agent_role != agent_role.strip():
        raise PolicyConfigurationError(
            f"agent_role at policy index {index} must not have surrounding whitespace"
        )

    allowed_tools = _parse_tool_list(
        raw_rule["allowed_tools"], field="allowed_tools", index=index
    )
    denied_tools = _parse_tool_list(
        raw_rule["denied_tools"], field="denied_tools", index=index
    )
    overlap = allowed_tools & denied_tools
    if overlap:
        conflicting = ", ".join(sorted(overlap))
        raise PolicyConfigurationError(
            f"Policy at index {index} both allows and denies: {conflicting}"
        )
    max_rate = raw_rule["max_rate_per_minute"]
    if isinstance(max_rate, bool) or not isinstance(max_rate, int) or max_rate <= 0:
        raise PolicyConfigurationError(
            f"max_rate_per_minute at policy index {index} must be a positive integer"
        )

    return PolicyRule(
        agent_role=agent_role,
        allowed_tools=allowed_tools,
        denied_tools=denied_tools,
        max_rate_per_minute=max_rate,
    )


def _parse_tool_list(value: object, *, field: str, index: int) -> frozenset[str]:
    if not isinstance(value, list) or any(
        not isinstance(tool, str)
        or not tool
        or tool != tool.strip()
        or len(tool) > 128
        or any(character not in _TOOL_NAME_CHARACTERS for character in tool)
        for tool in value
    ):
        raise PolicyConfigurationError(
            f"{field} at policy index {index} must contain clean tool names "
            "between 1 and 128 characters"
        )
    if len(value) != len(set(value)):
        raise PolicyConfigurationError(
            f"{field} at policy index {index} contains duplicate tool names"
        )
    return frozenset(value)
