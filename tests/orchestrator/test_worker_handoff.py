"""TDD integration tests for orchestrator.worker (EphemeralWorker)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import pytest

from orchestrator import (
    ArtifactMiddleware,
    ArtifactStore,
    CampaignRecord,
    OrchestratorDB,
    TaskStateMachine,
    TaskStatus,
    WorkerStatus,
)
from orchestrator.stuck_breaker import StuckBreakerConfig
from orchestrator.worker import (
    EphemeralWorker,
    WorkerBudgetExceededError,
    WorkerConfig,
    count_tokens,
)
from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    BudgetLimits,
    ModelRate,
    PricingTable,
)
from pentestagent.llm.llm import LLMResponse
from pentestagent.store.sqlite_store import FactStore
from pentestagent.tools.registry import Tool, ToolSchema

from .conftest import make_task_spec


@dataclass
class _FakeToolCallFunction:
    name: str
    arguments: str


@dataclass
class _FakeToolCall:
    id: str
    function: _FakeToolCallFunction


def _tc(call_id: str, name: str, args: dict[str, Any]) -> _FakeToolCall:
    return _FakeToolCall(
        id=call_id,
        function=_FakeToolCallFunction(name=name, arguments=json.dumps(args)),
    )


class _FakeRuntime:
    environment: Any = None
    plan: Any = None


class _ScriptedLLM:
    """Deterministic async LLM double capturing every request."""

    def __init__(
        self,
        responses: list[LLMResponse | Exception],
        *,
        model: str = "test-model",
        budget_breaker: Optional[BudgetCircuitBreaker] = None,
        self_record_budget: bool = False,
    ) -> None:
        self.model = model
        self.budget_breaker = budget_breaker
        self._self_record_budget = self_record_budget
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.clear_memory_calls = 0

    @property
    def call_count(self) -> int:
        return len(self.calls)

    def clear_memory(self) -> None:
        self.clear_memory_calls += 1

    async def generate(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: Optional[list[Tool]] = None,
        stream: bool = False,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        del stream
        if self.budget_breaker is not None and self._self_record_budget:
            self.budget_breaker.check_before_call(model=self.model)

        self.calls.append(
            {
                "system_prompt": system_prompt,
                "messages": list(messages),
                "tool_names": [t.name for t in tools] if tools else None,
                "max_tokens": max_tokens,
            }
        )
        if not self._responses:
            raise RuntimeError("ScriptedLLM ran out of scripted responses")
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item

        if self.budget_breaker is not None and self._self_record_budget:
            usage = item.usage or {}
            self.budget_breaker.record_call(
                model=item.model or self.model,
                prompt_tokens=int(usage.get("prompt_tokens", 0)),
                completion_tokens=int(usage.get("completion_tokens", 0)),
                count_step=True,
                source="generate",
            )
        return item


def _make_pricing_table(rate_per_million: float = 1000.0) -> PricingTable:
    return PricingTable(
        inline_rates={
            "test-model": ModelRate(
                input_per_million=rate_per_million,
                output_per_million=rate_per_million,
            )
        }
    )


def _usage(prompt: int = 100, completion: int = 0) -> dict[str, int]:
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }


def _make_tool(name: str, fn: Any) -> Tool:
    return Tool(
        name=name,
        description=f"Test tool {name}",
        schema=ToolSchema(properties={}, required=[]),
        execute_fn=fn,
        category="test",
    )


def _make_artifact_store(orch_db: OrchestratorDB, tmp_path: Path) -> ArtifactStore:
    return ArtifactStore(orch_db, tmp_path / "workspace")


def _make_fact_tool(fact_store: FactStore) -> Tool:
    async def _exec(args: dict[str, Any], runtime: Any) -> str:
        del runtime
        host = str(args.get("host", "10.10.10.10"))
        fact_store.upsert_host(host, os="Linux")
        return f"Recorded host {host}"

    return Tool(
        name="record_fact",
        description="Record host fact into test FactStore.",
        schema=ToolSchema(properties={"host": {"type": "string"}}, required=[]),
        execute_fn=_exec,
        category="utility",
    )


async def test_history_isolation_across_consecutive_runs(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    t1 = state_machine.create_task(
        created_campaign.id, make_task_spec(objective="Task ONE secret marker ALPHA")
    )
    t2 = state_machine.create_task(
        created_campaign.id, make_task_spec(objective="Task TWO objective BETA")
    )

    llm = _ScriptedLLM(
        [
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "completed",
                        "summary": "Finished ALPHA cleanly.",
                        "new_facts_count": 0,
                        "failed_attempts": [],
                        "suggested_next_vectors": [],
                        "steps_used": 1,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(50, 50),
                model="test-model",
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "completed",
                        "summary": "Finished BETA cleanly.",
                        "new_facts_count": 0,
                        "failed_attempts": [],
                        "suggested_next_vectors": [],
                        "steps_used": 1,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(50, 50),
                model="test-model",
            ),
        ]
    )

    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
        scope=["10.10.10.10"],
    )

    res1 = await worker.run(t1, initial_context="CONTEXT_FROM_TASK_ONE_XYZ")
    res2 = await worker.run(t2, initial_context="Fresh context for task two")

    assert res1.status is WorkerStatus.COMPLETED
    assert res2.status is WorkerStatus.COMPLETED
    assert llm.clear_memory_calls == 2
    assert len(llm.calls[1]["messages"]) == 1
    second_prompt = str(llm.calls[1]["messages"][0]["content"])
    assert "ALPHA" not in second_prompt
    assert "CONTEXT_FROM_TASK_ONE_XYZ" not in second_prompt
    assert "BETA" in second_prompt


async def test_initial_context_bounded_to_1500_tokens(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id,
        make_task_spec(
            host="10.10.10.42",
            objective="Fingerprint HTTP service on port 8080",
            acceptance_criteria=["Identify web server version"],
        ),
    )
    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="Done fingerprinting.",
                tool_calls=None,
                usage=_usage(100, 10),
                model="test-model",
            )
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
        scope=["10.10.10.42"],
        config=WorkerConfig(max_initial_context_tokens=1500),
    )

    huge_context = " ".join(f"tokenword_{i}" for i in range(6000))
    res = await worker.run(task, initial_context=huge_context)

    assert res.status is WorkerStatus.COMPLETED
    sent_prompt = str(llm.calls[0]["messages"][0]["content"])
    assert count_tokens(sent_prompt) <= 1500
    assert "10.10.10.42" in sent_prompt
    assert "Fingerprint HTTP service on port 8080" in sent_prompt
    assert "Identify web server version" in sent_prompt


async def test_successful_structured_handoff_with_fact_store_and_no_campaign_mutation(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    fact_store = FactStore(tmp_path / "facts.db")
    task = state_machine.create_task(created_campaign.id, make_task_spec())
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=20),
        pricing_table=_make_pricing_table(1000.0),
    )
    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="Recording host",
                tool_calls=[_tc("c1", "record_fact", {"host": "10.10.10.10"})],
                usage=_usage(100, 0),  # $0.10
                model="test-model",
            ),
            LLMResponse(
                content=(
                    "```json\n"
                    + json.dumps(
                        {
                            "status": "completed",
                            "summary": "Host 10.10.10.10 recorded.",
                            "new_facts_count": 999,  # overridden by verified delta
                            "failed_attempts": [],
                            "suggested_next_vectors": ["Enumerate SMB shares"],
                            "steps_used": 99,  # overridden by worker
                            "cost_used_usd": 99.0,  # overridden by worker
                        }
                    )
                    + "\n```"
                ),
                tool_calls=None,
                usage=_usage(100, 0),  # $0.10
                model="test-model",
            ),
        ],
        budget_breaker=breaker,
        self_record_budget=True,
    )

    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_fact_tool(fact_store)],
        artifact_store=store,
        budget_breaker=breaker,
        fact_store=fact_store,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.COMPLETED
    assert res.new_facts_count == 1
    assert res.steps_used == 2
    assert res.cost_used_usd == pytest.approx(0.20)
    assert res.suggested_next_vectors == ["Enumerate SMB shares"]

    # No double counting in global breaker.
    assert breaker.snapshot().total_steps == 2
    assert breaker.snapshot().total_cost_usd == pytest.approx(0.20)

    # Task updated, campaign untouched.
    updated_task = orch_db.get_task(task.id)
    assert updated_task is not None
    assert updated_task.status is TaskStatus.COMPLETED
    assert updated_task.steps_used == 2
    assert updated_task.cost_used_usd == pytest.approx(0.20)
    assert updated_task.result_summary == "Host 10.10.10.10 recorded."

    campaign_after = orch_db.get_campaign(created_campaign.id)
    assert campaign_after is not None
    assert campaign_after.steps_used == 0
    assert campaign_after.cost_used_usd == 0.0

    event_types = [e.event_type for e in orch_db.list_task_events(created_campaign.id, task_id=task.id)]
    assert "worker_started" in event_types
    assert "worker_finished" in event_types


async def test_local_max_steps_per_attempt_and_closing_cost_accounting(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id,
        make_task_spec(max_steps=5, max_cost_usd=5.0, max_attempts=2),
    )

    async def _echo(args: dict[str, Any], runtime: Any) -> str:
        del runtime
        return f"Exit Code: 0\nok {args.get('n')}"

    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=10.0, max_steps=50),
        pricing_table=_make_pricing_table(1000.0),
    )
    # Attempt 1: 5 loop steps + 1 cheap closing call (no tools)
    responses_a1: list[LLMResponse | Exception] = [
        LLMResponse(
            content="",
            tool_calls=[_tc(f"c{i}", "terminal", {"command": f"echo {i}", "n": i})],
            usage=_usage(100, 0),  # $0.10 each
            model="test-model",
        )
        for i in range(5)
    ]
    responses_a1.append(
        LLMResponse(
            content=json.dumps(
                {
                    "status": "failed",
                    "summary": "Hit step budget after 5 probes.",
                    "new_facts_count": 0,
                    "failed_attempts": [],
                    "suggested_next_vectors": ["Try banner grab"],
                    "steps_used": 5,
                    "cost_used_usd": 0.5,
                }
            ),
            tool_calls=None,
            usage=_usage(50, 0),  # $0.05 closing call
            model="test-model",
        )
    )
    llm1 = _ScriptedLLM(responses_a1, budget_breaker=breaker, self_record_budget=False)
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm1,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _echo)],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )

    res1 = await worker.run(task)
    assert res1.status is WorkerStatus.FAILED
    assert res1.steps_used == 5  # closing call NOT counted as a step
    assert res1.cost_used_usd == pytest.approx(0.55)  # closing call USD IS included
    assert llm1.calls[-1]["tool_names"] is None  # cheap closing call has NO tools

    t_after_1 = orch_db.get_task(task.id)
    assert t_after_1 is not None
    assert t_after_1.status is TaskStatus.FAILED
    assert t_after_1.attempts == 1
    assert t_after_1.steps_used == 5
    assert t_after_1.cost_used_usd == pytest.approx(0.55)

    # Retry attempt 2: gets a fresh 5 steps (per-attempt max_steps) and auto-exhausts.
    t_retry = state_machine.transition_task(task.id, TaskStatus.PENDING, reason="retry")
    responses_a2: list[LLMResponse | Exception] = [
        LLMResponse(
            content="",
            tool_calls=[_tc(f"r{i}", "terminal", {"command": f"probe {i}", "n": i})],
            usage=_usage(10, 0),
            model="test-model",
        )
        for i in range(5)
    ]
    responses_a2.append(
        LLMResponse(
            content="invalid json for fallback test",
            tool_calls=None,
            usage=_usage(10, 0),
            model="test-model",
        )
    )
    llm2 = _ScriptedLLM(responses_a2, budget_breaker=breaker, self_record_budget=False)
    worker2 = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm2,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _echo)],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )
    res2 = await worker2.run(t_retry)
    assert res2.status is WorkerStatus.FAILED
    assert res2.steps_used == 5
    t_after_2 = orch_db.get_task(task.id)
    assert t_after_2 is not None
    assert t_after_2.status is TaskStatus.EXHAUSTED
    assert t_after_2.steps_used == 10
    assert t_after_2.attempts == 2


async def test_local_max_cost_usd_cumulative_cutoff(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id,
        make_task_spec(max_steps=10, max_cost_usd=0.25, max_attempts=2),
    )

    async def _ok(args: dict[str, Any], runtime: Any) -> str:
        del runtime
        return f"Exit Code: 0\n{args}"

    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=50),
        pricing_table=_make_pricing_table(1000.0),
    )
    # Step 1 spends $0.20; next turn starts -> ok (0.20 < 0.25), spends $0.10 -> cumulative $0.30 >= $0.25
    # stops BEFORE 3rd LLM call and without closing call!
    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "terminal", {"command": "step 1"})],
                usage=_usage(200, 0),
                model="test-model",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c2", "terminal", {"command": "step 2"})],
                usage=_usage(100, 0),
                model="test-model",
            ),
        ],
        budget_breaker=breaker,
        self_record_budget=False,
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _ok)],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )
    res = await worker.run(task)
    assert res.status is WorkerStatus.FAILED
    assert llm.call_count == 2
    assert res.cost_used_usd == pytest.approx(0.30)

    # Retry attempt 2: already at cumulative cost 0.30 >= 0.25 -> 0 LLM calls, auto-exhausted!
    t_retry = state_machine.transition_task(task.id, TaskStatus.PENDING, reason="retry")
    llm_retry = _ScriptedLLM([], budget_breaker=breaker, self_record_budget=False)
    worker_retry = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm_retry,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _ok)],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )
    res_retry = await worker_retry.run(t_retry)
    assert llm_retry.call_count == 0
    assert res_retry.status is WorkerStatus.FAILED
    t_final = orch_db.get_task(task.id)
    assert t_final is not None
    assert t_final.status is TaskStatus.EXHAUSTED


async def test_global_budget_pre_exhausted_zero_llm_calls(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(created_campaign.id, make_task_spec())
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=0.10, max_steps=10),
        pricing_table=_make_pricing_table(1000.0),
    )
    breaker.record_call("test-model", 100, 0, count_step=True)

    llm = _ScriptedLLM([], budget_breaker=breaker)
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )

    with pytest.raises(WorkerBudgetExceededError) as exc_info:
        await worker.run(task)

    err = exc_info.value
    assert isinstance(err, BudgetExceededError)
    assert llm.call_count == 0
    assert err.worker_result.status is WorkerStatus.INTERRUPTED
    assert err.task_record.status is TaskStatus.INTERRUPTED

    persisted = orch_db.get_task(task.id)
    assert persisted is not None
    assert persisted.status is TaskStatus.INTERRUPTED
    events = [
        e.event_type for e in orch_db.list_task_events(created_campaign.id, task_id=task.id)
    ]
    assert "budget_exceeded" in events


async def test_global_budget_mid_run_exhaustion_zero_extra_calls(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(created_campaign.id, make_task_spec())

    async def _fail_tool(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return "Exit Code: 1\npermission denied"

    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=2),
        pricing_table=_make_pricing_table(1000.0),
    )
    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "terminal", {"command": "cmd 1"})],
                usage=_usage(50, 0),
                model="test-model",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c2", "terminal", {"command": "cmd 2"})],
                usage=_usage(50, 0),
                model="test-model",
            ),
        ],
        budget_breaker=breaker,
        self_record_budget=True,
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _fail_tool)],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )

    with pytest.raises(WorkerBudgetExceededError) as exc_info:
        await worker.run(task)

    err = exc_info.value
    assert llm.call_count == 2  # NO closing synthesis call
    assert err.worker_result.status is WorkerStatus.INTERRUPTED
    assert len(err.worker_result.failed_attempts) >= 1
    assert err.task_record.status is TaskStatus.INTERRUPTED
    assert orch_db.list_failed_attempts(created_campaign.id, task_id=task.id)

    # Re-running an INTERRUPTED task while global budget is still exhausted
    # must NOT consume another attempt.
    with pytest.raises(WorkerBudgetExceededError):
        await worker.run(err.task_record)
    same_task = orch_db.get_task(task.id)
    assert same_task is not None
    assert same_task.attempts == 1


async def test_stuck_breaker_warn_nudge_and_abort_with_failed_attempts(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=10, max_cost_usd=5.0)
    )

    async def _fail_with_secret(args: dict[str, Any], runtime: Any) -> str:
        del runtime
        return (
            f"Exit Code: 1\nError running {args.get('command')} "
            "OPENAI_API_KEY=sk-1234567890abcdef123456"
        )

    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "terminal", {"command": "nmap 10.10.10.10"})],
                usage=_usage(20, 0),
                model="test-model",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c2", "terminal", {"command": "nmap  10.10.10.10"})],
                usage=_usage(20, 0),
                model="test-model",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c3", "terminal", {"command": "nmap\t10.10.10.10"})],
                usage=_usage(20, 0),
                model="test-model",
            ),
            # Closing synthesis raises -> tests deterministic fallback!
            RuntimeError("closing llm down"),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _fail_with_secret)],
        artifact_store=store,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.STUCK
    assert "sk-1234567890abcdef123456" not in res.summary
    assert len(res.failed_attempts) >= 1

    # WARN system message was injected after attempt 2.
    third_call_roles = [
        (m.get("role"), m.get("content", "")) for m in llm.calls[2]["messages"]
    ]
    assert any(role == "system" and "tactic" in content.lower() for role, content in third_call_roles)

    persisted_task = orch_db.get_task(task.id)
    assert persisted_task is not None
    assert persisted_task.status is TaskStatus.STUCK

    persisted_fails = orch_db.list_failed_attempts(created_campaign.id, task_id=task.id)
    assert len(persisted_fails) >= 1
    for fa in persisted_fails:
        assert "sk-1234567890abcdef123456" not in fa.reason

    events = orch_db.list_task_events(created_campaign.id, task_id=task.id)
    event_types = [e.event_type for e in events]
    assert "stuck_warn" in event_types
    assert "stuck_abort" in event_types
    for ev in events:
        assert "sk-1234567890abcdef123456" not in (ev.reason or "")
        assert "sk-1234567890abcdef123456" not in json.dumps(ev.payload)


async def test_nudge_pivot_injected_once_at_70_percent(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=10, max_cost_usd=5.0)
    )

    async def _empty_ok(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return "Exit Code: 0\nnothing found"

    responses: list[LLMResponse | Exception] = [
        LLMResponse(
            content="",
            tool_calls=[_tc(f"c{i}", "terminal", {"command": f"echo {i}"})],
            usage=_usage(10, 0),
            model="test-model",
        )
        for i in range(1, 9)
    ]
    responses.append(
        LLMResponse(
            content="Completed after pivot.",
            tool_calls=None,
            usage=_usage(10, 0),
            model="test-model",
        )
    )
    llm = _ScriptedLLM(responses)
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _empty_ok)],
        artifact_store=store,
        scope=["10.10.10.10"],
        config=WorkerConfig(stuck_config=StuckBreakerConfig(max_steps=10)),
    )
    res = await worker.run(task)
    assert res.status is WorkerStatus.COMPLETED
    events = [
        e.event_type for e in orch_db.list_task_events(created_campaign.id, task_id=task.id)
    ]
    assert events.count("stuck_nudge_pivot") == 1


async def test_artifact_middleware_offload_and_excavation_tools(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(created_campaign.id, make_task_spec())
    mw = ArtifactMiddleware(store, campaign_id=created_campaign.id, task_id=task.id)

    huge_lines = [f"line {i}: noise" for i in range(120)]
    huge_lines[60] = "line 60: SECRET_SERVICE_BANNER=OpenSSH_9.9"
    huge_output = "Exit Code: 0\n" + "\n".join(huge_lines)

    async def _big_scan(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return huge_output

    # Step 1: scan returns huge output -> offloaded!
    # Step 2: test inspects artifact id via dynamic callback or DB lookup in custom LLM
    class _ExcavatingLLM(_ScriptedLLM):
        async def generate(
            self,
            system_prompt: str,
            messages: list[dict[str, Any]],
            tools: Optional[list[Tool]] = None,
            stream: bool = False,
            max_tokens: Optional[int] = None,
        ) -> LLMResponse:
            if len(self.calls) == 1:
                tool_msg = next(m["content"] for m in reversed(messages) if m["role"] == "tool")
                assert "[artifact_offloaded]" in tool_msg
                marker = "artifact_id="
                aid = tool_msg.split(marker, 1)[1].split()[0]
                self._responses.insert(
                    0,
                    LLMResponse(
                        content="",
                        tool_calls=[
                            _tc(
                                "g1",
                                "grep_artifact",
                                {"artifact_id": aid, "pattern": "SECRET_SERVICE_BANNER"},
                            ),
                            _tc(
                                "r1",
                                "read_artifact_lines",
                                {"artifact_id": aid, "start_line": 60, "end_line": 63},
                            ),
                        ],
                        usage=_usage(20, 0),
                        model="test-model",
                    ),
                )
            elif len(self.calls) == 2:
                tool_msgs = [m["content"] for m in messages if m["role"] == "tool"]
                assert any("OpenSSH_9.9" in content for content in tool_msgs)
            return await super().generate(
                system_prompt, messages, tools=tools, stream=stream, max_tokens=max_tokens
            )

    llm = _ExcavatingLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "terminal", {"command": "nmap -sV 10.10.10.10"})],
                usage=_usage(20, 0),
                model="test-model",
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "completed",
                        "summary": "Found OpenSSH_9.9 inside offloaded artifact.",
                        "new_facts_count": 0,
                        "failed_attempts": [],
                        "suggested_next_vectors": [],
                        "steps_used": 3,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(20, 0),
                model="test-model",
            ),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _big_scan)],
        artifact_store=store,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task, artifact_middleware=mw)
    assert res.status is WorkerStatus.COMPLETED
    artifacts = orch_db.list_artifacts(created_campaign.id, task_id=task.id)
    assert len(artifacts) == 1
    assert "grep_artifact" in (llm.calls[0]["tool_names"] or [])
    assert "read_artifact_lines" in (llm.calls[0]["tool_names"] or [])


async def test_scope_rejection_and_hallucinated_artifact_id_sanitized(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=5, max_cost_usd=5.0)
    )

    async def _never_called(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        raise AssertionError("Out-of-scope tool should not execute")

    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "terminal", {"command": "nmap 192.168.99.99"})],
                usage=_usage(10, 0),
                model="test-model",
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "completed",
                        "summary": "Blocked by scope.",
                        "new_facts_count": 0,
                        "failed_attempts": [
                            {
                                "host": "10.10.10.10",
                                "service": "terminal",
                                "technique": "nmap 192.168.99.99",
                                "reason": "Out of scope target rejected",
                                "evidence_artifact_id": "art-does-not-exist",
                            }
                        ],
                        "suggested_next_vectors": [],
                        "steps_used": 2,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(10, 0),
                model="test-model",
            ),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _never_called)],
        artifact_store=store,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.COMPLETED
    fails = orch_db.list_failed_attempts(created_campaign.id, task_id=task.id)
    assert len(fails) == 1
    assert fails[0].evidence_artifact_id is None


async def test_closing_call_invalid_schema_triggers_fallback_and_tool_exception(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=5, max_cost_usd=5.0)
    )

    async def _boom(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        raise RuntimeError("socket reset by peer")

    llm = _ScriptedLLM(
        [
            *[
                LLMResponse(
                    content="",
                    tool_calls=[_tc(f"e{i}", "terminal", {"command": f"op {i}"})],
                    usage=_usage(10, 0),
                    model="test-model",
                )
                for i in range(4)
            ],
            # Closing call returns schema-invalid JSON (extra field forbidden).
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "stuck",
                        "summary": "bad schema",
                        "new_facts_count": 0,
                        "extra_bad_field": 123,
                    }
                ),
                tool_calls=None,
                usage=_usage(10, 0),
                model="test-model",
            ),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _boom)],
        artifact_store=store,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.STUCK
    assert len(res.failed_attempts) == 4
    t_persisted = orch_db.get_task(task.id)
    assert t_persisted is not None
    assert t_persisted.status is TaskStatus.STUCK
    assert len(orch_db.list_failed_attempts(created_campaign.id, task_id=task.id)) == 4


async def test_closing_call_skipped_when_global_budget_exhausted_at_close(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=5, max_cost_usd=5.0)
    )

    async def _fail(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return "Exit Code: 1\nconnection refused"

    # Global max_steps=3 exactly matches 3 identical calls triggering STUCK abort ->
    # when entering forced close, global budget has 0 remaining steps so closing LLM
    # MUST be skipped and deterministic fallback MUST persist WorkerResult!
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=3),
        pricing_table=_make_pricing_table(1000.0),
    )
    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "terminal", {"command": "same cmd"})],
                usage=_usage(10, 0),
                model="test-model",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c2", "terminal", {"command": "same cmd"})],
                usage=_usage(10, 0),
                model="test-model",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c3", "terminal", {"command": "same cmd"})],
                usage=_usage(10, 0),
                model="test-model",
            ),
        ],
        budget_breaker=breaker,
        self_record_budget=False,
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _fail)],
        artifact_store=store,
        budget_breaker=breaker,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.STUCK
    assert llm.call_count == 3  # NO 4th closing call!
    assert len(res.failed_attempts) == 1
    assert res.failed_attempts[0].technique == "same cmd"
    t_after = orch_db.get_task(task.id)
    assert t_after is not None
    assert t_after.status is TaskStatus.STUCK


async def test_middleware_validation_and_missing_store(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    task = state_machine.create_task(created_campaign.id, make_task_spec())
    worker_no_store = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=_ScriptedLLM([]),
        runtime=_FakeRuntime(),
        tools=[],
    )
    with pytest.raises(ValueError, match="ArtifactMiddleware"):
        await worker_no_store.run(task)

    store = _make_artifact_store(orch_db, tmp_path)
    wrong_mw = ArtifactMiddleware(
        store, campaign_id=created_campaign.id, task_id="task-other"
    )
    with pytest.raises(ValueError, match="task_id"):
        await worker_no_store.run(task, artifact_middleware=wrong_mw)

    wrong_camp_mw = ArtifactMiddleware(
        store, campaign_id="camp-other", task_id=task.id
    )
    with pytest.raises(ValueError, match="campaign_id"):
        await worker_no_store.run(task, artifact_middleware=wrong_camp_mw)


async def test_worker_config_helpers_and_edge_cases(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    from orchestrator import FailedAttemptRecord, TaskNotFoundError
    from orchestrator import worker as worker_mod

    with pytest.raises(ValueError):
        WorkerConfig(max_initial_context_tokens=0)
    with pytest.raises(ValueError):
        WorkerConfig(max_initial_context_tokens=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        WorkerConfig(tool_timeout_sec=0)
    with pytest.raises(ValueError):
        WorkerConfig(closing_max_tokens=False)  # type: ignore[arg-type]

    assert count_tokens("") == 0
    assert worker_mod.truncate_to_token_budget("", 10) == ""
    assert worker_mod.truncate_to_token_budget("hello", 0) == ""
    tiny = worker_mod.truncate_to_token_budget("word " * 50, 2)
    assert count_tokens(tiny) <= 2
    assert worker_mod._redact_clip("abcdef", 3) == "abc"
    assert worker_mod._extract_usage_tokens("invalid") == (0, 0)
    assert worker_mod._extract_json_object("   ") is None
    assert worker_mod._extract_json_object("[1, 2, 3]") is None

    # Dict, malformed, invalid JSON, and non-dict JSON tool call parsing.
    assert worker_mod._parse_tool_call(
        {"id": "x1", "name": "term", "arguments": '{"a": 1}'}, 0
    ) == ("x1", "term", {"a": 1})
    assert worker_mod._parse_tool_call(
        {"id": "x2", "name": "term", "arguments": "[1, 2]"}, 0
    ) == ("x2", "term", {"value": [1, 2]})
    assert worker_mod._parse_tool_call(
        {"id": "x3", "name": "term", "arguments": "{bad"}, 0
    ) == ("x3", "term", {"raw": "{bad"})
    assert worker_mod._parse_tool_call(
        {"id": "x4", "name": "term", "arguments": 123}, 0
    ) == ("x4", "term", {})
    assert worker_mod._parse_tool_call(object(), 5) == ("call_5", "", {})

    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(created_campaign.id, make_task_spec())
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=_ScriptedLLM([]),
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
    )

    # _build_initial_prompt when prefix exceeds max_tokens.
    tiny_prompt = worker_mod._build_initial_prompt(task, "extra context", 5)
    assert count_tokens(tiny_prompt) <= 5

    # _sanitize_failed_attempts accepts FailedAttemptRecord and skips non-dicts.
    sanitized = worker._sanitize_failed_attempts(
        task,
        [
            FailedAttemptRecord(
                host="10.10.10.10",
                service="ssh",
                technique="brute",
                reason="denied",
            ),
            "ignored-non-dict",
        ],
    )
    assert len(sanitized) == 1

    # _parse_worker_result strict rejections.
    for bad_payload in [
        '{"status": "bogus", "summary": "x"}',
        '{"status": 123, "summary": "x"}',
        '{"status": "completed", "summary": "  "}',
        '{"status": "completed", "summary": "ok", "failed_attempts": "nope"}',
        '{"status": "completed", "summary": "ok", "suggested_next_vectors": "nope"}',
        '{"status": "completed", "summary": "ok", "suggested_next_vectors": [1]}',
    ]:
        assert (
            worker._parse_worker_result(
                task=task,
                raw_content=bad_payload,
                forced_status=None,
                step_trace=(),
                steps_used=1,
                cost_used_usd=0.0,
                new_facts_count=0,
                strict_json_only=True,
            )
            is None
        )

    # Suggested vectors capped at 10.
    capped = worker._parse_worker_result(
        task=task,
        raw_content=json.dumps(
            {
                "status": "completed",
                "summary": "ok",
                "suggested_next_vectors": [f"vec {i}" for i in range(15)],
            }
        ),
        forced_status=None,
        step_trace=(),
        steps_used=1,
        cost_used_usd=0.0,
        new_facts_count=0,
        strict_json_only=True,
    )
    assert capped is not None
    assert len(capped.suggested_next_vectors) == 10

    # Non-existent task raises TaskNotFoundError.
    missing_task = task.model_copy(update={"id": "task-missing"})
    with pytest.raises(TaskNotFoundError):
        await worker.run(missing_task)


async def test_worker_empty_response_unknown_tool_running_resume_and_budget_during_generate(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)

    # 1. Empty/error LLM response fails cleanly.
    t_err = state_machine.create_task(created_campaign.id, make_task_spec())
    w_err = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=_ScriptedLLM(
            [
                LLMResponse(
                    content="",
                    tool_calls=None,
                    usage=_usage(10, 0),
                    model="test-model",
                    finish_reason="error",
                )
            ]
        ),
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
    )
    r_err = await w_err.run(t_err)
    assert r_err.status is WorkerStatus.FAILED

    # 2. Unknown tool + natural completion returning schema-invalid JSON -> fallback.
    t_unk = state_machine.create_task(created_campaign.id, make_task_spec())
    t_unk_running = state_machine.transition_task(
        t_unk.id, TaskStatus.RUNNING, reason="resume"
    )
    w_unk = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=_ScriptedLLM(
            [
                LLMResponse(
                    content="",
                    tool_calls=[_tc("u1", "nonexistent_tool", {"x": 1})],
                    usage=_usage(10, 0),
                    model="test-model",
                ),
                LLMResponse(
                    content='{"status": "completed", "summary": "bad", "extra": 1}',
                    tool_calls=None,
                    usage=_usage(10, 0),
                    model="test-model",
                ),
            ]
        ),
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
    )
    r_unk = await w_unk.run(t_unk_running)
    assert r_unk.status is WorkerStatus.COMPLETED
    assert len(r_unk.failed_attempts) == 1

    # 3. BudgetExceededError raised directly inside llm.generate().
    t_gen_b = state_machine.create_task(created_campaign.id, make_task_spec())
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
        pricing_table=_make_pricing_table(1000.0),
    )
    b_exc = BudgetExceededError(
        limit_type="cost",
        reason="provider cap reached",
        snapshot=breaker.snapshot(),
    )
    w_gen_b = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=_ScriptedLLM([b_exc], budget_breaker=breaker),
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
        budget_breaker=breaker,
    )
    with pytest.raises(WorkerBudgetExceededError):
        await w_gen_b.run(t_gen_b)

    # 4. BudgetExceededError raised during record_call() for unpriced model.
    t_unpriced = state_machine.create_task(created_campaign.id, make_task_spec())
    unpriced_breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
        pricing_table=PricingTable(),
    )
    w_unpriced = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=_ScriptedLLM(
            [
                LLMResponse(
                    content="hi",
                    tool_calls=None,
                    usage=_usage(10, 10),
                    model="completely-unpriced-xyz-model",
                )
            ],
            model="test-model",
            budget_breaker=unpriced_breaker,
        ),
        runtime=_FakeRuntime(),
        tools=[],
        artifact_store=store,
        budget_breaker=BudgetCircuitBreaker(
            global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
            pricing_table=_make_pricing_table(1000.0),
        ),
    )
    # Use a breaker with pricing only for "test-model", response reports unpriced model -> triggers record_call BudgetExceededError
    w_unpriced.budget_breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=1.0, max_steps=10),
        pricing_table=_make_pricing_table(1000.0),
    )
    with pytest.raises(WorkerBudgetExceededError) as exc_info:
        await w_unpriced.run(t_unpriced)
    assert exc_info.value.limit_type == "unpriced_model"


def test_worker_system_prompt_documents_shell_free_and_artifact_rules() -> None:
    from orchestrator.worker import _WORKER_SYSTEM_PROMPT

    assert "NO shell" in _WORKER_SYSTEM_PROMPT
    assert "argv only" in _WORKER_SYSTEM_PROMPT
    assert "which a b c" in _WORKER_SYSTEM_PROMPT
    assert "grep_artifact" in _WORKER_SYSTEM_PROMPT
    assert "read_artifact_lines" in _WORKER_SYSTEM_PROMPT
    assert "record_fact" in _WORKER_SYSTEM_PROMPT
    assert "Negative Memory" in _WORKER_SYSTEM_PROMPT


def test_worker_system_prompt_documents_anti_lockout_rule() -> None:
    from orchestrator.worker import _WORKER_SYSTEM_PROMPT

    assert "lockout" in _WORKER_SYSTEM_PROMPT.lower()
    assert "1-2" in _WORKER_SYSTEM_PROMPT
    assert "KDC_ERR_CLIENT_REVOKED" in _WORKER_SYSTEM_PROMPT


def test_worker_system_prompt_documents_step_efficiency_rules() -> None:
    from orchestrator.worker import _WORKER_SYSTEM_PROMPT

    assert "batch" in _WORKER_SYSTEM_PROMPT.lower()
    assert "services" in _WORKER_SYSTEM_PROMPT
    assert "ls /usr/bin" in _WORKER_SYSTEM_PROMPT
    assert "find /" in _WORKER_SYSTEM_PROMPT
    assert "netexec smb" in _WORKER_SYSTEM_PROMPT
    assert "smbclient -L" in _WORKER_SYSTEM_PROMPT


def test_worker_system_prompt_documents_calibration_rules() -> None:
    from orchestrator.worker import _WORKER_SYSTEM_PROMPT

    assert "bash -c" in _WORKER_SYSTEM_PROMPT
    assert "setsid" in _WORKER_SYSTEM_PROMPT
    assert "nohup" in _WORKER_SYSTEM_PROMPT
    assert "newline" in _WORKER_SYSTEM_PROMPT.lower()
    assert "open" in _WORKER_SYSTEM_PROMPT.lower()
    assert "filtered" in _WORKER_SYSTEM_PROMPT.lower()
    assert "closed" in _WORKER_SYSTEM_PROMPT.lower()
    assert "consolidat" in _WORKER_SYSTEM_PROMPT.lower()
    assert "--host-timeout 60s" in _WORKER_SYSTEM_PROMPT
    assert "--version-all" in _WORKER_SYSTEM_PROMPT
    assert "Missing:" in _WORKER_SYSTEM_PROMPT
    assert "smbclient(impacket)" in _WORKER_SYSTEM_PROMPT
    assert 'entity="credential"' in _WORKER_SYSTEM_PROMPT
    assert 'severity="info"' in _WORKER_SYSTEM_PROMPT
    assert "ninja.hack0" in _WORKER_SYSTEM_PROMPT


@pytest.mark.asyncio
async def test_worker_budget_warning_and_closing_defaults_and_clean_fallback(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    from orchestrator.worker import _StepTraceEntry

    assert WorkerConfig().closing_max_tokens == 1200

    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=5, max_cost_usd=5.0)
    )

    async def _ok(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return "Exit Code: 0\nok"

    llm = _ScriptedLLM(
        [
            *[
                LLMResponse(
                    content="",
                    tool_calls=[_tc(f"w{i}", "terminal", {"command": f"echo step{i}"})],
                    usage=_usage(10, 0),
                    model="test-model",
                )
                for i in range(4)
            ],
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "completed",
                        "summary": "Wrapped up cleanly after warning.",
                        "new_facts_count": 0,
                        "failed_attempts": [],
                        "suggested_next_vectors": [],
                        "steps_used": 5,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(10, 0),
                model="test-model",
            ),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _ok)],
        artifact_store=store,
        scope=["10.10.10.10"],
    )
    res = await worker.run(task)
    assert res.status is WorkerStatus.COMPLETED

    # Warning injected after step 3 (5 - 3 == 2), visible on call index 3 (step 4).
    assert any(
        m.get("role") == "system" and "[BUDGET_WARNING]" in str(m.get("content", ""))
        for m in llm.calls[3]["messages"]
    )
    warn_events = [
        e
        for e in orch_db.list_task_events(created_campaign.id, task_id=task.id)
        if e.event_type == "worker_budget_warning"
    ]
    assert len(warn_events) == 1

    # Deterministic fallback extracts clean command from terminal JSON and deduplicates.
    trace = [
        _StepTraceEntry(
            step_number=1,
            tool_name="terminal",
            technique='{"command": "rpcclient -N 10.10.10.10", "timeout": 30}',
            exit_code=-1,
            tool_exception=True,
            error_text="[Errno 2] No such file or directory",
            artifact_id=None,
            new_facts_count=0,
        ),
        _StepTraceEntry(
            step_number=2,
            tool_name="terminal",
            technique='{"command": "rpcclient -N 10.10.10.10", "timeout": 60}',
            exit_code=-1,
            tool_exception=True,
            error_text="[Errno 2] No such file or directory",
            artifact_id=None,
            new_facts_count=0,
        ),
    ]
    deduped = worker._build_deterministic_failed_attempts(task, trace)
    assert len(deduped) == 1
    assert deduped[0].technique == "rpcclient -N 10.10.10.10"


@pytest.mark.asyncio
async def test_worker_emits_preventive_stuck_warn_on_third_consecutive_error(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=8, max_cost_usd=5.0)
    )

    async def _fail(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return "Exit Code: 1\nbad flag"

    llm = _ScriptedLLM(
        [
            *[
                LLMResponse(
                    content="",
                    tool_calls=[_tc(f"e{i}", "terminal", {"command": f"badcmd {i}"})],
                    usage=_usage(10, 0),
                    model="test-model",
                )
                for i in range(4)
            ],
            RuntimeError("skip closing llm"),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _fail)],
        artifact_store=store,
        scope=["10.10.10.10"],
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.STUCK

    fourth_call_msgs = llm.calls[3]["messages"]
    assert any(
        m.get("role") == "system" and "3/4" in str(m.get("content", ""))
        for m in fourth_call_msgs
    )

    warn_events = [
        e
        for e in orch_db.list_task_events(created_campaign.id, task_id=task.id)
        if e.event_type == "stuck_warn"
    ]
    assert len(warn_events) == 1
    assert warn_events[0].payload.get("consecutive_errors") == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tool_timeout_sec", "input_args", "expected_arg_timeout", "expected_exec_timeout"),
    [
        (120, {"command": "nmap 10.10.10.10", "timeout": 300}, 120, 125),
        (120, {"command": "nmap 10.10.10.10"}, 90, 95),
        (120, {"command": "nmap 10.10.10.10", "timeout": 30}, 30, 35),
        (60, {"command": "nmap 10.10.10.10"}, 60, 65),
    ],
)
async def test_worker_clamps_terminal_timeout_and_adds_cleanup_margin(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_timeout_sec: int,
    input_args: dict[str, Any],
    expected_arg_timeout: int,
    expected_exec_timeout: int,
) -> None:
    from pentestagent.tools.executor import ExecutionResult, ToolExecutor

    store = _make_artifact_store(orch_db, tmp_path)
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=5, max_cost_usd=5.0)
    )
    captured: list[tuple[dict[str, Any], Any]] = []
    orig_execute = ToolExecutor.execute

    async def _spy_execute(self, tool, arguments, timeout=None):
        if tool.name == "terminal":
            captured.append((dict(arguments), timeout))
            return ExecutionResult(
                tool_name="terminal",
                arguments=arguments,
                result="Exit Code: 0\nok",
                success=True,
            )
        return await orig_execute(self, tool, arguments, timeout=timeout)

    monkeypatch.setattr(ToolExecutor, "execute", _spy_execute)

    async def _noop(args: dict[str, Any], runtime: Any) -> str:
        del args, runtime
        return "Exit Code: 0\nok"

    llm = _ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("t1", "terminal", dict(input_args))],
                usage=_usage(10, 0),
                model="test-model",
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "completed",
                        "summary": "done",
                        "new_facts_count": 0,
                        "failed_attempts": [],
                        "suggested_next_vectors": [],
                        "steps_used": 2,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(10, 0),
                model="test-model",
            ),
        ]
    )
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=[_make_tool("terminal", _noop)],
        artifact_store=store,
        scope=["10.10.10.10"],
        config=WorkerConfig(tool_timeout_sec=tool_timeout_sec),
    )

    res = await worker.run(task)
    assert res.status is WorkerStatus.COMPLETED
    assert len(captured) == 1
    passed_args, passed_timeout = captured[0]
    assert passed_args["timeout"] == expected_arg_timeout
    assert passed_timeout == expected_exec_timeout
    # Original logged technique must not have been mutated to inject timeout
    tool_events = [
        e
        for e in orch_db.list_task_events(created_campaign.id, task_id=task.id)
        if e.event_type == "tool_executed"
    ]
    assert len(tool_events) == 1
    logged_tech = json.loads(tool_events[0].payload["technique"])
    assert logged_tech == input_args


@pytest.mark.asyncio
async def test_llm_generate_respects_count_step_flag() -> None:
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, MagicMock

    from pentestagent.llm.llm import LLM, ModelConfig

    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=10.0, max_steps=10),
        pricing_table=_make_pricing_table(rate_per_million=1000.0),
    )
    llm = LLM(model="test-model", config=ModelConfig(), budget_breaker=breaker)
    fake_choice = SimpleNamespace(
        message=SimpleNamespace(content="ok", tool_calls=None),
        finish_reason="stop",
    )
    fake_resp = SimpleNamespace(
        choices=[fake_choice],
        usage={"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        model="test-model",
    )
    llm._litellm = MagicMock()
    llm._litellm.acompletion = AsyncMock(return_value=fake_resp)

    await llm.generate(
        system_prompt="sys",
        messages=[{"role": "user", "content": "hi"}],
        tools=None,
        count_step=False,
    )
    snap_after_no_step = breaker.snapshot()
    assert snap_after_no_step.total_steps == 0
    assert snap_after_no_step.total_cost_usd > 0.0

    await llm.generate(
        system_prompt="sys",
        messages=[{"role": "user", "content": "hi"}],
        tools=None,
    )
    snap_after_default = breaker.snapshot()
    assert snap_after_default.total_steps == 1
    assert snap_after_default.total_cost_usd > snap_after_no_step.total_cost_usd


@pytest.mark.asyncio
async def test_worker_closing_does_not_burn_breaker_step_and_tripping_step_reconciles(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    # Part 1: closing call passes count_step=False so breaker steps == worker result steps_used
    class _StepAwareFakeLLM:
        def __init__(self, responses: list[LLMResponse], breaker: BudgetCircuitBreaker) -> None:
            self.model = "test-model"
            self.budget_breaker = breaker
            self._responses = list(responses)
            self.count_step_calls: list[bool] = []

        def clear_memory(self) -> None:
            return None

        async def generate(
            self,
            system_prompt: str,
            messages: list[dict[str, Any]],
            tools: Optional[list[Tool]] = None,
            stream: bool = False,
            max_tokens: Optional[int] = None,
            count_step: bool = True,
        ) -> LLMResponse:
            del system_prompt, messages, tools, stream, max_tokens
            self.count_step_calls.append(count_step)
            self.budget_breaker.check_before_call(model=self.model)
            item = self._responses.pop(0)
            usage = item.usage or {}
            self.budget_breaker.record_call(
                model=item.model or self.model,
                prompt_tokens=int(usage.get("prompt_tokens", 0)),
                completion_tokens=int(usage.get("completion_tokens", 0)),
                count_step=count_step,
                source="generate",
            )
            return item

    breaker1 = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=10.0, max_steps=10),
        pricing_table=_make_pricing_table(rate_per_million=1000.0),
    )
    failing_tool = _make_tool("probe", lambda args, rt: "Exit Code: 1\nError: nope")
    llm1 = _StepAwareFakeLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("c1", "probe", {"k": 1})],
                usage=_usage(100, 0),
                model="test-model",
                finish_reason="tool_calls",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c2", "probe", {"k": 1})],
                usage=_usage(100, 0),
                model="test-model",
                finish_reason="tool_calls",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("c3", "probe", {"k": 1})],
                usage=_usage(100, 0),
                model="test-model",
                finish_reason="tool_calls",
            ),
            LLMResponse(
                content=json.dumps(
                    {
                        "status": "stuck",
                        "summary": "Stopped on repeated error",
                        "new_facts_count": 0,
                        "failed_attempts": [],
                        "suggested_next_vectors": [],
                        "steps_used": 0,
                        "cost_used_usd": 0.0,
                    }
                ),
                tool_calls=None,
                usage=_usage(50, 0),
                model="test-model",
                finish_reason="stop",
            ),
        ],
        breaker1,
    )
    t1 = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=10, max_cost_usd=5.0)
    )
    store1 = ArtifactStore(orch_db, tmp_path / "ws_step1")
    w1 = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm1,
        runtime=_FakeRuntime(),
        tools=[failing_tool],
        artifact_store=store1,
        budget_breaker=breaker1,
        config=WorkerConfig(stuck_config=StuckBreakerConfig(max_steps=10, abort_on_repeat_count=3)),
    )
    res1 = await w1.run(t1)
    assert res1.status is WorkerStatus.STUCK
    assert res1.steps_used == 3
    assert llm1.count_step_calls == [True, True, True, False]
    assert breaker1.snapshot().total_steps == res1.steps_used
    assert breaker1.snapshot().total_cost_usd == pytest.approx(res1.cost_used_usd)

    # Part 2: MAX_STEPS trips inside generate() after billing step 2 -> DB reconciles to 2
    breaker2 = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=10.0, max_steps=2),
        pricing_table=_make_pricing_table(rate_per_million=1000.0),
    )
    llm2 = _StepAwareFakeLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[_tc("s1", "probe", {"k": 1})],
                usage=_usage(100, 0),
                model="test-model",
                finish_reason="tool_calls",
            ),
            LLMResponse(
                content="",
                tool_calls=[_tc("s2", "probe", {"k": 2})],
                usage=_usage(100, 0),
                model="test-model",
                finish_reason="tool_calls",
            ),
        ],
        breaker2,
    )
    t2 = state_machine.create_task(
        created_campaign.id, make_task_spec(max_steps=10, max_cost_usd=5.0)
    )
    store2 = ArtifactStore(orch_db, tmp_path / "ws_step2")
    w2 = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm2,
        runtime=_FakeRuntime(),
        tools=[failing_tool],
        artifact_store=store2,
        budget_breaker=breaker2,
    )
    with pytest.raises(WorkerBudgetExceededError) as exc_info:
        await w2.run(t2)
    assert breaker2.snapshot().total_steps == 2
    assert exc_info.value.worker_result.steps_used == 2
    assert exc_info.value.task_record.steps_used == 2
    assert exc_info.value.worker_result.cost_used_usd == pytest.approx(
        breaker2.snapshot().total_cost_usd
    )


def test_worker_compacts_older_tool_outputs_when_prompt_grows() -> None:
    from orchestrator.worker import _compact_messages_for_llm, _estimate_messages_tokens

    small_msgs: list[dict[str, Any]] = [
        {"role": "user", "content": "Task ID: t-1\nObjective: scan"},
        {"role": "assistant", "content": "", "tool_calls": []},
        {"role": "tool", "tool_call_id": "c1", "content": "ok"},
    ]
    assert _compact_messages_for_llm(small_msgs) == small_msgs

    big_body = "X" * 3200
    offload_msg = (
        "[artifact_offloaded] artifact_id=art-abc123 tool=terminal exit_code=0 lines=400 bytes=20000\n"
        + ("line sample " * 260)
    )
    msgs: list[dict[str, Any]] = [{"role": "user", "content": "Task ID: t-big\nObjective: audit"}]
    for i in range(10):
        msgs.append({"role": "assistant", "content": "", "tool_calls": [{"id": f"c{i}"}]})
        if i == 1:
            content = offload_msg
        elif i == 2:
            content = "short ok"
        else:
            content = f"TOOL_{i}_" + big_body
        msgs.append({"role": "tool", "tool_call_id": f"c{i}", "content": content})

    original_snapshot = [dict(m) for m in msgs]
    before_toks = _estimate_messages_tokens(msgs)
    assert before_toks > 6500

    compacted = _compact_messages_for_llm(msgs)
    after_toks = _estimate_messages_tokens(compacted)

    # Original messages untouched
    assert msgs == original_snapshot
    # Initial prompt preserved verbatim
    assert compacted[0]["content"] == msgs[0]["content"]
    # Last 3 tool messages preserved verbatim
    tool_indices = [idx for idx, m in enumerate(msgs) if m.get("role") == "tool"]
    for recent_idx in tool_indices[-3:]:
        assert compacted[recent_idx]["content"] == msgs[recent_idx]["content"]
    # Short older tool message preserved verbatim
    assert compacted[tool_indices[2]]["content"] == "short ok"
    # Older large tool messages compacted & artifact header preserved
    for pos, older_idx in enumerate(tool_indices[:-3]):
        if pos == 2:
            continue
        txt = str(compacted[older_idx]["content"])
        assert len(txt) <= 600
        assert "older tool output compacted" in txt
    assert "[artifact_offloaded] artifact_id=art-abc123" in str(compacted[tool_indices[1]]["content"])
    assert after_toks < before_toks * 0.5



