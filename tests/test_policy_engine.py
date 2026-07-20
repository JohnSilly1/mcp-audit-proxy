from __future__ import annotations

import asyncio
import json
import multiprocessing
from pathlib import Path

import pytest

from policy_engine import PolicyConfigurationError, PolicyEngine, PolicyRule


def _process_rate_limit_worker(
    database_path: str,
    start_event: object,
    result_queue: object,
) -> None:
    rule = PolicyRule(
        agent_role="support",
        allowed_tools=frozenset({"read_db"}),
        denied_tools=frozenset(),
        max_rate_per_minute=15,
    )
    engine = PolicyEngine(
        {"support": rule},
        rate_limit_db_path=Path(database_path),
        clock=lambda: 1000,
    )
    start_event.wait()

    async def consume() -> int:
        decisions = [
            await engine.authorize(
                agent_id="shared-process-agent",
                agent_role="support",
                tool_name="read_db",
            )
            for _ in range(10)
        ]
        return sum(decision.allowed for decision in decisions)

    result_queue.put(asyncio.run(consume()))


def test_denied_tools_take_precedence_over_allowed_tools() -> None:
    engine = PolicyEngine(
        {
            "support": PolicyRule(
                agent_role="support",
                allowed_tools=frozenset({"read_db", "delete_user"}),
                denied_tools=frozenset({"delete_user"}),
                max_rate_per_minute=10,
            )
        }
    )

    decision = asyncio.run(
        engine.authorize(
            agent_id="agent-1",
            agent_role="support",
            tool_name="delete_user",
        )
    )

    assert decision.allowed is False
    assert decision.reason == "tool_explicitly_denied"


def test_rate_limit_is_per_agent_and_uses_a_sliding_window() -> None:
    now = [100.0]
    engine = PolicyEngine(
        {
            "support": PolicyRule(
                agent_role="support",
                allowed_tools=frozenset({"read_db"}),
                denied_tools=frozenset(),
                max_rate_per_minute=2,
            )
        },
        clock=lambda: now[0],
    )

    async def scenario() -> list[bool]:
        decisions = []
        for _ in range(3):
            decision = await engine.authorize(
                agent_id="agent-1",
                agent_role="support",
                tool_name="read_db",
            )
            decisions.append(decision.allowed)

        other_agent = await engine.authorize(
            agent_id="agent-2",
            agent_role="support",
            tool_name="read_db",
        )
        decisions.append(other_agent.allowed)

        now[0] += 60.0
        after_window = await engine.authorize(
            agent_id="agent-1",
            agent_role="support",
            tool_name="read_db",
        )
        decisions.append(after_window.allowed)
        return decisions

    assert asyncio.run(scenario()) == [True, True, False, True, True]


def test_denied_attempts_also_consume_agent_rate_capacity() -> None:
    engine = PolicyEngine(
        {
            "support": PolicyRule(
                agent_role="support",
                allowed_tools=frozenset({"read_db"}),
                denied_tools=frozenset({"delete_user"}),
                max_rate_per_minute=2,
            )
        }
    )

    async def scenario() -> list[str]:
        decisions = [
            await engine.authorize(
                agent_id="agent-1",
                agent_role="support",
                tool_name="delete_user",
            )
            for _ in range(2)
        ]
        decisions.append(
            await engine.authorize(
                agent_id="agent-1",
                agent_role="support",
                tool_name="read_db",
            )
        )
        return [decision.reason for decision in decisions]

    assert asyncio.run(scenario()) == [
        "tool_explicitly_denied",
        "tool_explicitly_denied",
        "rate_limit_exceeded",
    ]


def test_invalid_policy_file_fails_closed(tmp_path: Path) -> None:
    policy_path = tmp_path / "policies.json"
    policy_path.write_text(
        json.dumps(
            {
                "policies": [
                    {
                        "agent_role": "support",
                        "allowed_tools": ["read_db"],
                        "denied_tools": [],
                        "max_rate_per_minute": 0,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(PolicyConfigurationError, match="positive integer"):
        PolicyEngine.from_file(policy_path)

    policy_path.write_text(
        '{"policies":[],"policies":[]}',
        encoding="utf-8",
    )
    with pytest.raises(PolicyConfigurationError, match="duplicate key"):
        PolicyEngine.from_file(policy_path)


def test_contradictory_policy_is_rejected(tmp_path: Path) -> None:
    policy_path = tmp_path / "policies.json"
    policy_path.write_text(
        json.dumps(
            {
                "policies": [
                    {
                        "agent_role": "support",
                        "allowed_tools": ["delete_user"],
                        "denied_tools": ["delete_user"],
                        "max_rate_per_minute": 1,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(PolicyConfigurationError, match="both allows and denies"):
        PolicyEngine.from_file(policy_path)


def test_policy_root_rejects_unrecognized_configuration(tmp_path: Path) -> None:
    policy_path = tmp_path / "policies.json"
    policy_path.write_text(
        json.dumps({"policies": [], "unexpected": True}),
        encoding="utf-8",
    )

    with pytest.raises(PolicyConfigurationError, match="exactly one"):
        PolicyEngine.from_file(policy_path)


def test_sqlite_rate_limit_is_shared_between_engine_instances(tmp_path: Path) -> None:
    database_path = tmp_path / "rate_limits.sqlite3"
    rule = PolicyRule(
        agent_role="support",
        allowed_tools=frozenset({"read_db"}),
        denied_tools=frozenset(),
        max_rate_per_minute=3,
    )
    engines = (
        PolicyEngine(
            {"support": rule},
            rate_limit_db_path=database_path,
            clock=lambda: 1000,
        ),
        PolicyEngine(
            {"support": rule},
            rate_limit_db_path=database_path,
            clock=lambda: 1000,
        ),
    )

    async def scenario() -> list[bool]:
        decisions = await asyncio.gather(
            *[
                engines[index % 2].authorize(
                    agent_id="shared-agent",
                    agent_role="support",
                    tool_name="read_db",
                )
                for index in range(10)
            ]
        )
        return [decision.allowed for decision in decisions]

    decisions = asyncio.run(scenario())
    assert decisions.count(True) == 3
    assert decisions.count(False) == 7


def test_sqlite_rate_limit_is_atomic_across_processes(tmp_path: Path) -> None:
    context = multiprocessing.get_context("spawn")
    start_event = context.Event()
    result_queue = context.Queue()
    database_path = tmp_path / "rate_limits.sqlite3"
    processes = [
        context.Process(
            target=_process_rate_limit_worker,
            args=(str(database_path), start_event, result_queue),
        )
        for _ in range(4)
    ]

    for process in processes:
        process.start()
    start_event.set()
    allowed = [result_queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)

    assert [process.exitcode for process in processes] == [0, 0, 0, 0]
    assert sum(allowed) == 15
