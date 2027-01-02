"""TDD contract, self-repair, DAG, ownership, and budget tests for Strategist."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import pytest

from orchestrator.contracts import (
    CampaignRecord,
    CampaignSpec,
    StrategistAction,
    TaskStatus,
)
from orchestrator.db import OrchestratorDB
from orchestrator.state_machine import (
    DependencyCycleError,
    InvalidTransitionError,
    OrphanDependencyError,
    TaskStateMachine,
)
from orchestrator.strategist import (
    Strategist,
    StrategistConfig,
    StrategistOwnershipError,
    StrategistSchemaError,
)
from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    BudgetLimits,
    ModelRate,
    PricingTable,
)
from pentestagent.llm.llm import LLMResponse

from .conftest import make_task_spec


class _FakePlannerLLM:
    """Deterministic async planner LLM double."""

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

    def clear_memory(self) -> None:
        self.clear_memory_calls += 1

    async def generate(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: Optional[list[Any]] = None,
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
                "tools": tools,
                "max_tokens": max_tokens,
            }
        )
        if not self._responses:
            raise RuntimeError("FakePlannerLLM exhausted responses")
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


def _resp(content: str, prompt_tokens: int = 100, completion_tokens: int = 50) -> LLMResponse:
    return LLMResponse(
        content=content,
        tool_calls=None,
        usage={
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
        model="test-model",
        finish_reason="stop",
    )


def _make_breaker(
    *, max_cost_usd: Optional[float] = 10.0, max_steps: Optional[int] = 100, rate: float = 1000.0
) -> BudgetCircuitBreaker:
    pricing = PricingTable(
        inline_rates={
            "test-model": ModelRate(input_per_million=rate, output_per_million=rate)
        }
    )
    return BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=max_cost_usd, max_steps=max_steps),
        pricing_table=pricing,
    )


def _valid_task_dict(
    *,
    host: str = "10.10.10.10",
    phase: str = "recon",
    depends_on: Optional[list[str]] = None,
    priority: int = 60,
    objective: str = "Enumerate open ports and service banners.",
) -> dict[str, Any]:
    return {
        "host": host,
        "phase": phase,
        "tool_profile": "recon_default",
        "objective": objective,
        "acceptance_criteria": ["Identify open ports"],
        "depends_on": [] if depends_on is None else depends_on,
        "priority": priority,
        "max_steps": 15,
        "max_cost_usd": 1.0,
        "max_attempts": 3,
    }


async def test_strategist_calls_llm_without_tools_and_clears_memory(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
) -> None:
    payload = {"action": "finish", "rationale": "Objective already met."}
    llm = _FakePlannerLLM([_resp(json.dumps(payload))])
    strategist = Strategist(db=orch_db, llm=llm)

    outcome = await strategist.plan_and_apply(created_campaign.id, "SNAPSHOT_TEXT")

    assert outcome.decision.action is StrategistAction.FINISH
    assert outcome.attempts_used == 1
    assert outcome.llm_calls == 1
    assert llm.clear_memory_calls == 1
    assert len(llm.calls) == 1
    assert llm.calls[0]["tools"] is None
    assert "SNAPSHOT_TEXT" in llm.calls[0]["messages"][0]["content"]


async def test_strategist_valid_dispatch_cancel_reprioritize_atomic(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> None:
    t_cancel = state_machine.create_task(
        created_campaign.id, make_task_spec(objective="Obsolete task"), task_id="task-cancel"
    )
    t_reprio = state_machine.create_task(
        created_campaign.id,
        make_task_spec(objective="Important task", priority=20),
        task_id="task-reprio",
    )

    payload = {
        "action": "dispatch",
        "rationale": "Pivot to web enum after recon.",
        "new_tasks": [_valid_task_dict(phase="web", depends_on=[t_reprio.id])],
        "cancel_task_ids": [t_cancel.id],
        "reprioritize": {t_reprio.id: 95},
    }
    llm = _FakePlannerLLM([_resp(json.dumps(payload))])
    strategist = Strategist(db=orch_db, llm=llm)

    outcome = await strategist.plan_and_apply(created_campaign.id, "SNAP")

    assert outcome.decision.action is StrategistAction.DISPATCH
    assert len(outcome.created_tasks) == 1
    assert outcome.cancelled_task_ids == [t_cancel.id]
    assert len(outcome.reprioritized_tasks) == 1

    cancelled_row = orch_db.get_task(t_cancel.id)
    reprio_row = orch_db.get_task(t_reprio.id)
    assert cancelled_row is not None and cancelled_row.status is TaskStatus.CANCELLED
    assert reprio_row is not None and reprio_row.priority == 95

    events = orch_db.list_task_events(created_campaign.id)
    event_types = {ev.event_type for ev in events}
    assert "cancelled_by_strategist" in event_types
    assert "reprioritized" in event_types
    assert "created" in event_types


async def test_strategist_self_repair_succeeds_on_attempt_2_and_3(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
) -> None:
    # Case A: malformed JSON -> repaired on attempt 2.
    valid_json = json.dumps({"action": "finish", "rationale": "Recovered cleanly."})
    llm_a = _FakePlannerLLM([_resp("{not valid json"), _resp(valid_json)])
    strat_a = Strategist(db=orch_db, llm=llm_a, config=StrategistConfig(max_repair_retries=2))

    outcome_a = await strat_a.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome_a.decision.action is StrategistAction.FINISH
    assert outcome_a.attempts_used == 2
    assert outcome_a.llm_calls == 2
    assert "json" in llm_a.calls[1]["messages"][-1]["content"].lower()

    # Case B: Pydantic extra="forbid" then action inconsistency -> repaired on attempt 3.
    bad_extra = json.dumps({"action": "finish", "rationale": "x", "bogus": 1})
    bad_combo = json.dumps(
        {"action": "finish", "rationale": "x", "new_tasks": [_valid_task_dict()]}
    )
    llm_b = _FakePlannerLLM([_resp(bad_extra), _resp(bad_combo), _resp(valid_json)])
    strat_b = Strategist(db=orch_db, llm=llm_b, config=StrategistConfig(max_repair_retries=2))

    outcome_b = await strat_b.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome_b.decision.action is StrategistAction.FINISH
    assert outcome_b.attempts_used == 3
    assert outcome_b.llm_calls == 3
    assert "bogus" in llm_b.calls[1]["messages"][-1]["content"]
    assert "new_tasks" in llm_b.calls[2]["messages"][-1]["content"]


async def test_strategist_fail_closed_after_3_broken_json_no_db_mutation(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> None:
    existing = state_machine.create_task(
        created_campaign.id, make_task_spec(objective="Baseline"), task_id="task-base"
    )
    events_before = orch_db.list_task_events(created_campaign.id)

    llm = _FakePlannerLLM(
        [_resp("{broken1"), _resp("not json at all"), _resp('{"action": "unknown"}')]
    )
    strategist = Strategist(db=orch_db, llm=llm, config=StrategistConfig(max_repair_retries=2))

    with pytest.raises(StrategistSchemaError) as exc_info:
        await strategist.plan_and_apply(created_campaign.id, "SNAP")

    err = exc_info.value
    assert err.attempts == 3
    assert err.llm_calls == 3
    assert len(err.errors) == 3

    tasks_after = orch_db.list_tasks(created_campaign.id)
    events_after = orch_db.list_task_events(created_campaign.id)
    assert [t.id for t in tasks_after] == [existing.id]
    assert len(events_after) == len(events_before)


async def test_strategist_rejects_dependency_cycle_and_rolls_back_atomically(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> None:
    t_cancel = state_machine.create_task(
        created_campaign.id, make_task_spec(priority=10), task_id="task-c"
    )
    t_reprio = state_machine.create_task(
        created_campaign.id, make_task_spec(priority=20), task_id="task-r"
    )

    # Self-loop in new_tasks combined with valid cancel and reprioritize.
    payload_self = {
        "action": "dispatch",
        "rationale": "Cycle test",
        "new_tasks": [_valid_task_dict(depends_on=["new-1"])],
        "cancel_task_ids": [t_cancel.id],
        "reprioritize": {t_reprio.id: 99},
    }
    llm = _FakePlannerLLM([_resp(json.dumps(payload_self))])
    strategist = Strategist(db=orch_db, llm=llm)

    with pytest.raises(DependencyCycleError):
        await strategist.plan_and_apply(created_campaign.id, "SNAP", new_task_ids=["new-1"])

    # Rollback verified: neither cancel nor reprioritize persisted.
    assert orch_db.get_task(t_cancel.id).status is TaskStatus.PENDING  # type: ignore[union-attr]
    assert orch_db.get_task(t_reprio.id).priority == 20  # type: ignore[union-attr]
    assert len(orch_db.list_tasks(created_campaign.id)) == 2

    # 2-node cycle in new_tasks.
    payload_2cycle = {
        "action": "dispatch",
        "rationale": "Two-node cycle",
        "new_tasks": [
            _valid_task_dict(depends_on=["n2"]),
            _valid_task_dict(depends_on=["n1"]),
        ],
    }
    llm2 = _FakePlannerLLM([_resp(json.dumps(payload_2cycle))])
    strategist2 = Strategist(db=orch_db, llm=llm2)
    with pytest.raises(DependencyCycleError):
        await strategist2.plan_and_apply(created_campaign.id, "SNAP", new_task_ids=["n1", "n2"])
    assert len(orch_db.list_tasks(created_campaign.id)) == 2


async def test_strategist_rejects_orphan_cross_campaign_and_cancelled_dependency(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> None:
    other = orch_db.create_campaign(
        CampaignSpec(
            name="Other",
            objective="Separate campaign",
            target_scope=["192.168.1.1"],
            max_cost_usd=5.0,
        )
    )
    other_task = state_machine.create_task(other.id, make_task_spec(host="192.168.1.1"))
    local_task = state_machine.create_task(
        created_campaign.id, make_task_spec(priority=15), task_id="task-local"
    )

    bad_cases = [
        {
            "action": "dispatch",
            "rationale": "Missing dep",
            "new_tasks": [_valid_task_dict(depends_on=["task-missing"])],
        },
        {
            "action": "dispatch",
            "rationale": "Cross-campaign dep",
            "new_tasks": [_valid_task_dict(depends_on=[other_task.id])],
        },
        {
            "action": "dispatch",
            "rationale": "Depends on task being cancelled in same decision",
            "new_tasks": [_valid_task_dict(depends_on=[local_task.id])],
            "cancel_task_ids": [local_task.id],
        },
    ]

    for payload in bad_cases:
        llm = _FakePlannerLLM([_resp(json.dumps(payload))])
        strategist = Strategist(db=orch_db, llm=llm)
        with pytest.raises(OrphanDependencyError):
            await strategist.plan_and_apply(created_campaign.id, "SNAP")

    # Local task stayed PENDING and no extra task was created.
    assert orch_db.get_task(local_task.id).status is TaskStatus.PENDING  # type: ignore[union-attr]
    assert len(orch_db.list_tasks(created_campaign.id)) == 1


async def test_strategist_validates_ownership_and_terminal_status(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> None:
    other = orch_db.create_campaign(
        CampaignSpec(
            name="Other2",
            objective="Another campaign",
            target_scope=["192.168.2.1"],
            max_cost_usd=5.0,
        )
    )
    other_task = state_machine.create_task(other.id, make_task_spec(host="192.168.2.1"))
    done_task = state_machine.create_task(
        created_campaign.id, make_task_spec(priority=30), task_id="task-done"
    )
    state_machine.transition_task(done_task.id, TaskStatus.RUNNING, reason="go")
    state_machine.transition_task(done_task.id, TaskStatus.COMPLETED, reason="done")

    ownership_cases = [
        {"action": "dispatch", "rationale": "x", "cancel_task_ids": [other_task.id]},
        {"action": "dispatch", "rationale": "x", "reprioritize": {other_task.id: 80}},
        {"action": "dispatch", "rationale": "x", "cancel_task_ids": ["task-ghost"]},
        {"action": "dispatch", "rationale": "x", "reprioritize": {"task-ghost": 80}},
    ]
    for payload in ownership_cases:
        llm = _FakePlannerLLM([_resp(json.dumps(payload))])
        strategist = Strategist(db=orch_db, llm=llm)
        with pytest.raises(StrategistOwnershipError):
            await strategist.plan_and_apply(created_campaign.id, "SNAP")

    terminal_cases = [
        {"action": "dispatch", "rationale": "x", "cancel_task_ids": [done_task.id]},
        {"action": "dispatch", "rationale": "x", "reprioritize": {done_task.id: 90}},
    ]
    for payload in terminal_cases:
        llm = _FakePlannerLLM([_resp(json.dumps(payload))])
        strategist = Strategist(db=orch_db, llm=llm)
        with pytest.raises(InvalidTransitionError):
            await strategist.plan_and_apply(created_campaign.id, "SNAP")

    assert orch_db.get_task(other_task.id).status is TaskStatus.PENDING  # type: ignore[union-attr]
    assert orch_db.get_task(done_task.id).priority == 30  # type: ignore[union-attr]


async def test_strategist_respects_budget_breaker_and_no_double_counting(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    del tmp_path
    # 1. Pre-exhausted breaker -> 0 LLM calls.
    pre_breaker = _make_breaker(max_cost_usd=0.05, rate=1000.0)
    pre_breaker.record_call("test-model", 100, 0, count_step=True, source="seed")
    llm_pre = _FakePlannerLLM([_resp(json.dumps({"action": "finish", "rationale": "no"}))])
    strat_pre = Strategist(db=orch_db, llm=llm_pre, budget_breaker=pre_breaker)

    with pytest.raises(BudgetExceededError):
        await strat_pre.plan_and_apply(created_campaign.id, "SNAP")
    assert len(llm_pre.calls) == 0

    # 2. Exhausted after attempt 1 (broken JSON) -> 0 repair calls.
    mid_breaker = _make_breaker(max_cost_usd=0.10, rate=1000.0)  # 100 tokens = $0.10
    llm_mid = _FakePlannerLLM(
        [
            _resp("{broken", prompt_tokens=100, completion_tokens=0),
            _resp(json.dumps({"action": "finish", "rationale": "should not run"})),
        ]
    )
    strat_mid = Strategist(db=orch_db, llm=llm_mid, budget_breaker=mid_breaker)

    with pytest.raises(BudgetExceededError) as exc_info:
        await strat_mid.plan_and_apply(created_campaign.id, "SNAP")
    assert len(llm_mid.calls) == 1
    assert getattr(exc_info.value, "llm_calls", 0) == 1
    assert getattr(exc_info.value, "cost_used_usd", 0.0) == pytest.approx(0.10)

    # 3. Self-recording LLM must NOT be double counted in BudgetCircuitBreaker.
    sr_breaker = _make_breaker(max_cost_usd=10.0, rate=1000.0)
    llm_sr = _FakePlannerLLM(
        [_resp(json.dumps({"action": "finish", "rationale": "ok"}), 100, 0)],
        budget_breaker=sr_breaker,
        self_record_budget=True,
    )
    strat_sr = Strategist(db=orch_db, llm=llm_sr, budget_breaker=sr_breaker)
    outcome = await strat_sr.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome.cost_used_usd == pytest.approx(0.10)
    assert sr_breaker.snapshot().total_cost_usd == pytest.approx(0.10)
    assert sr_breaker.snapshot().total_steps == 1


async def test_strategist_edge_cases_config_fences_errors_and_budget_exceptions(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
) -> None:
    from orchestrator.state_machine import CampaignNotFoundError
    from orchestrator.strategist import StrategistBudgetExceededError

    # Config validation.
    with pytest.raises(ValueError):
        StrategistConfig(max_repair_retries=-1)
    with pytest.raises(ValueError):
        StrategistConfig(max_tokens=0)

    # Empty, multi-fence, non-dict JSON, and LLM error finish_reason -> self-repair then success.
    fenced_valid = '```json\n{"action": "finish", "rationale": "fenced ok"}\n```'
    llm_repair = _FakePlannerLLM(
        [
            _resp(""),
            _resp("```json\n{}\n```\n```json\n{}\n```"),
            _resp("[1, 2, 3]"),
            LLMResponse(
                content="upstream error",
                tool_calls=None,
                usage="not-a-dict",  # type: ignore[arg-type]
                model="test-model",
                finish_reason="error",
            ),
            _resp(fenced_valid),
        ]
    )
    strat = Strategist(
        db=orch_db,
        llm=llm_repair,
        config=StrategistConfig(max_repair_retries=4),
    )
    outcome = await strat.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome.decision.action is StrategistAction.FINISH
    assert outcome.attempts_used == 5

    # apply_decision validation errors.
    with pytest.raises(ValueError):
        strat.apply_decision(
            created_campaign.id, outcome.decision, new_task_ids=["extra-id"]
        )
    from orchestrator.contracts import StrategistDecision

    dispatch_valid = StrategistDecision.model_validate(
        {
            "action": "dispatch",
            "rationale": "dispatch validation",
            "new_tasks": [
                _valid_task_dict(),
                _valid_task_dict(host="10.10.10.11"),
            ],
        }
    )
    with pytest.raises(ValueError):
        strat.apply_decision(
            created_campaign.id, dispatch_valid, new_task_ids=["dup", "dup"]
        )
    with pytest.raises(ValueError):
        strat.apply_decision(
            created_campaign.id, dispatch_valid, new_task_ids=["valid-id", "   "]
        )
    with pytest.raises(CampaignNotFoundError):
        strat.apply_decision("camp-missing", outcome.decision)

    # BudgetExceededError raised directly inside llm.generate.
    breaker = _make_breaker(max_cost_usd=5.0, rate=1000.0)
    direct_exc = BudgetExceededError(
        limit_type="cost", reason="direct trip", snapshot=breaker.snapshot()
    )
    llm_exc = _FakePlannerLLM([direct_exc])
    strat_exc = Strategist(db=orch_db, llm=llm_exc, budget_breaker=breaker)
    with pytest.raises(StrategistBudgetExceededError):
        await strat_exc.plan_and_apply(created_campaign.id, "SNAP")

    # Unpriced model triggers BudgetExceededError during record_call.
    unpriced_breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=5.0),
        pricing_table=PricingTable(inline_rates={}),
    )
    llm_unpriced = _FakePlannerLLM(
        [
            LLMResponse(
                content=json.dumps({"action": "finish", "rationale": "x"}),
                tool_calls=None,
                usage={"prompt_tokens": 10, "completion_tokens": 5},
                model="unpriced-model",
                finish_reason="stop",
            )
        ],
        model="unpriced-model",
    )
    strat_unpriced = Strategist(
        db=orch_db, llm=llm_unpriced, budget_breaker=unpriced_breaker
    )
    with pytest.raises(StrategistBudgetExceededError):
        await strat_unpriced.plan_and_apply(created_campaign.id, "SNAP")


async def test_strategist_repair_state_errors_recovers_orphan_dep_and_unknown_profile(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
) -> None:
    from orchestrator.profiles import UnknownToolProfileError

    # 1. Recover from hallucinated depends_on placeholder IDs on attempt 2.
    bad_dep_task = _valid_task_dict(phase="enum", depends_on=["task-new-smb-enum"])
    bad_dep_task["tool_profile"] = "enum"
    good_task = _valid_task_dict(phase="enum", depends_on=[])
    good_task["tool_profile"] = "enum"

    llm_dep = _FakePlannerLLM(
        [
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Try chaining within batch",
                        "new_tasks": [bad_dep_task],
                    }
                )
            ),
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Fixed depends_on to empty list",
                        "new_tasks": [good_task],
                    }
                )
            ),
        ]
    )
    strat_dep = Strategist(
        db=orch_db,
        llm=llm_dep,
        config=StrategistConfig(
            max_repair_retries=2,
            repair_state_errors=True,
            validate_tool_profiles=True,
        ),
    )
    outcome_dep = await strat_dep.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome_dep.attempts_used == 2
    assert outcome_dep.llm_calls == 2
    assert len(outcome_dep.created_tasks) == 1
    assert "task-new-smb-enum" in llm_dep.calls[1]["messages"][-1]["content"]

    # 2. Recover from unknown tool_profile on attempt 2.
    bad_prof = _valid_task_dict(phase="web", depends_on=[])
    bad_prof["tool_profile"] = "web_default"
    good_prof = _valid_task_dict(phase="web", depends_on=[])
    good_prof["tool_profile"] = "web"

    llm_prof = _FakePlannerLLM(
        [
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Wrong profile name",
                        "new_tasks": [bad_prof],
                    }
                )
            ),
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Fixed profile name",
                        "new_tasks": [good_prof],
                    }
                )
            ),
        ]
    )
    strat_prof = Strategist(
        db=orch_db,
        llm=llm_prof,
        config=StrategistConfig(
            max_repair_retries=2,
            repair_state_errors=True,
            validate_tool_profiles=True,
        ),
    )
    outcome_prof = await strat_prof.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome_prof.attempts_used == 2
    assert outcome_prof.created_tasks[0].tool_profile == "web"
    assert "web_default" in llm_prof.calls[1]["messages"][-1]["content"]

    # 3. Fail closed when state error persists across all retries (zero extra DB rows).
    before_count = len(orch_db.list_tasks(created_campaign.id))
    llm_fail = _FakePlannerLLM(
        [
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Still wrong",
                        "new_tasks": [bad_dep_task],
                    }
                )
            )
            for _ in range(3)
        ]
    )
    strat_fail = Strategist(
        db=orch_db,
        llm=llm_fail,
        config=StrategistConfig(
            max_repair_retries=2,
            repair_state_errors=True,
            validate_tool_profiles=True,
        ),
    )
    with pytest.raises(OrphanDependencyError):
        await strat_fail.plan_and_apply(created_campaign.id, "SNAP")
    assert len(orch_db.list_tasks(created_campaign.id)) == before_count
    assert len(strat_fail.last_call_telemetry) == 3

    # 4. Fail closed on repeated UnknownToolProfileError.
    llm_bad_prof = _FakePlannerLLM(
        [
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Still bad profile",
                        "new_tasks": [bad_prof],
                    }
                )
            )
            for _ in range(2)
        ]
    )
    strat_bad_prof = Strategist(
        db=orch_db,
        llm=llm_bad_prof,
        config=StrategistConfig(
            max_repair_retries=1,
            repair_state_errors=True,
            validate_tool_profiles=True,
        ),
    )
    with pytest.raises(UnknownToolProfileError):
        await strat_bad_prof.plan_and_apply(created_campaign.id, "SNAP")

    # 5. Config validation rejects non-bool flags.
    with pytest.raises(ValueError):
        StrategistConfig(repair_state_errors="yes")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StrategistConfig(validate_tool_profiles=1)  # type: ignore[arg-type]


def test_strategist_system_prompt_documents_operational_and_safety_rules() -> None:
    from orchestrator.snapshot import estimate_tokens
    from orchestrator.strategist import _STRATEGIST_SYSTEM_PROMPT

    assert "lockout" in _STRATEGIST_SYSTEM_PROMPT.lower()
    assert "1-2" in _STRATEGIST_SYSTEM_PROMPT
    assert "KDC_ERR_CLIENT_REVOKED" in _STRATEGIST_SYSTEM_PROMPT
    assert "## Confirmed Facts" in _STRATEGIST_SYSTEM_PROMPT
    assert "53" in _STRATEGIST_SYSTEM_PROMPT
    assert "80/443" in _STRATEGIST_SYSTEM_PROMPT
    assert '"action": "finish"' in _STRATEGIST_SYSTEM_PROMPT
    assert "duplicate" in _STRATEGIST_SYSTEM_PROMPT.lower()
    assert "## Tasks" in _STRATEGIST_SYSTEM_PROMPT
    assert "8..12" in _STRATEGIST_SYSTEM_PROMPT
    assert "Runtime:" in _STRATEGIST_SYSTEM_PROMPT
    assert "[VERIFIED]" in _STRATEGIST_SYSTEM_PROMPT
    assert "verify" in _STRATEGIST_SYSTEM_PROMPT.lower()
    assert "Budget:" in _STRATEGIST_SYSTEM_PROMPT
    assert "20%" in _STRATEGIST_SYSTEM_PROMPT
    assert "Missing:" in _STRATEGIST_SYSTEM_PROMPT
    assert "reprioritize" in _STRATEGIST_SYSTEM_PROMPT
    assert estimate_tokens(_STRATEGIST_SYSTEM_PROMPT) <= 850


@pytest.mark.asyncio
async def test_strategist_deduplicates_pending_tasks_and_enforces_queue_cap(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> None:
    from orchestrator.contracts import StrategistDecision, TaskPhase
    from orchestrator.strategist import (
        DuplicateTaskError,
        PendingQueueLimitError,
    )

    existing = state_machine.create_task(
        created_campaign.id,
        make_task_spec(
            host="192.168.128.137",
            phase=TaskPhase.ENUM,
            tool_profile="enum",
            objective="Enumerate MSSQL instance version and authentication mode on SQL host",
        ),
        task_id="task-existing-mssql",
    )

    near_dup_task = {
        "host": "192.168.128.137",
        "phase": "enum",
        "tool_profile": "enum",
        "objective": "Enumerate MSSQL instance version and authentication mode for SQL",
        "acceptance_criteria": ["Confirm MSSQL version and auth mode"],
        "depends_on": [],
        "priority": 85,
        "max_steps": 10,
        "max_cost_usd": 0.15,
        "max_attempts": 2,
    }
    distinct_task = {
        "host": "192.168.128.133",
        "phase": "web",
        "tool_profile": "web",
        "objective": "Audit IIS HTTP service on port 80 for exposed routes and headers",
        "acceptance_criteria": ["Capture root HTTP headers and links"],
        "depends_on": [],
        "priority": 80,
        "max_steps": 10,
        "max_cost_usd": 0.15,
        "max_attempts": 2,
    }

    # 1. Near-duplicate against existing PENDING task raises DuplicateTaskError.
    strat_strict = Strategist(
        db=orch_db,
        llm=_FakePlannerLLM([]),
        config=StrategistConfig(max_pending_tasks=3, deduplicate_pending_tasks=True),
    )
    with pytest.raises(DuplicateTaskError):
        strat_strict.apply_decision(
            created_campaign.id,
            StrategistDecision.model_validate(
                {
                    "action": "dispatch",
                    "rationale": "Duplicate check",
                    "new_tasks": [near_dup_task],
                }
            ),
        )

    # 2. Same-batch duplicate raises DuplicateTaskError.
    with pytest.raises(DuplicateTaskError):
        strat_strict.apply_decision(
            created_campaign.id,
            StrategistDecision.model_validate(
                {
                    "action": "dispatch",
                    "rationale": "Batch dup",
                    "new_tasks": [distinct_task, {**distinct_task, "priority": 70}],
                }
            ),
        )

    # 3. Replacing existing pending task via cancel_task_ids is allowed.
    created, cancelled, _ = strat_strict.apply_decision(
        created_campaign.id,
        StrategistDecision.model_validate(
            {
                "action": "dispatch",
                "rationale": "Replace stale task",
                "new_tasks": [near_dup_task],
                "cancel_task_ids": [existing.id],
            }
        ),
    )
    assert cancelled == [existing.id]
    assert len(created) == 1

    # 4. PendingQueueLimitError enforced when cap exceeded and repaired via cancel_task_ids.
    llm_repair = _FakePlannerLLM(
        [
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Overflow queue",
                        "new_tasks": [
                            distinct_task,
                            {
                                **distinct_task,
                                "host": "192.168.128.136",
                                "phase": "enum",
                                "tool_profile": "enum",
                                "objective": "Audit WinRM HTTP and HTTPS endpoints on SHARE",
                            },
                        ],
                    }
                )
            ),
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Cancel old and dispatch one",
                        "new_tasks": [distinct_task],
                        "cancel_task_ids": [created[0].id],
                    }
                )
            ),
        ]
    )
    strat_repair = Strategist(
        db=orch_db,
        llm=llm_repair,
        config=StrategistConfig(
            max_repair_retries=1,
            repair_state_errors=True,
            max_pending_tasks=2,
            deduplicate_pending_tasks=True,
        ),
    )
    with pytest.raises(PendingQueueLimitError):
        strat_repair.apply_decision(
            created_campaign.id,
            StrategistDecision.model_validate(
                {
                    "action": "dispatch",
                    "rationale": "Too many pending",
                    "new_tasks": [
                        distinct_task,
                        {
                            **distinct_task,
                            "host": "192.168.128.136",
                            "phase": "enum",
                            "tool_profile": "enum",
                            "objective": "Audit WinRM HTTP and HTTPS endpoints on SHARE",
                        },
                    ],
                }
            ),
        )
    outcome = await strat_repair.plan_and_apply(created_campaign.id, "SNAP")
    assert outcome.attempts_used == 2
    assert outcome.cancelled_task_ids == [created[0].id]
    assert len(outcome.created_tasks) == 1

    # 5. Config validation rejects bad values.
    with pytest.raises(ValueError):
        StrategistConfig(max_pending_tasks=0)
    with pytest.raises(ValueError):
        StrategistConfig(max_pending_tasks=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StrategistConfig(deduplicate_pending_tasks="yes")  # type: ignore[arg-type]


