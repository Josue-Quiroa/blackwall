"""Deterministic E2E tests for Blackwall Phase 4 with ScriptedLLMProvider.

Zero network calls, zero API spend, exercising all 5 mandatory scenarios plus
deadlock and planner-cycle guardrails.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import pytest

from orchestrator import (
    ArtifactStore,
    CampaignRunner,
    CampaignSpec,
    CampaignStatus,
    EphemeralWorker,
    OrchestratorDB,
    RunnerConfig,
    SnapshotBuilder,
    Strategist,
    StrategistConfig,
    StuckBreakerConfig,
    TaskPhase,
    TaskStateMachine,
    TaskStatus,
    WorkerConfig,
    estimate_tokens,
)
from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetLimits,
    ModelRate,
    PricingTable,
)
from pentestagent.llm.llm import LLMResponse
from pentestagent.store.sqlite_store import FactStore
from pentestagent.tools.registry import Tool, ToolSchema


@dataclass
class _ToolCallFn:
    name: str
    arguments: str


@dataclass
class _ToolCall:
    id: str
    function: _ToolCallFn


def _tc(call_id: str, name: str, args: dict[str, Any]) -> _ToolCall:
    return _ToolCall(
        id=call_id,
        function=_ToolCallFn(name=name, arguments=json.dumps(args)),
    )


class _FakeRuntime:
    environment: Any = None
    plan: Any = None


@dataclass(frozen=True)
class CallRecord:
    call_index: int
    role: str  # "strategist" | "worker" | "worker_closing"
    system_prompt: str
    messages: list[dict[str, Any]]
    tool_names: Optional[list[str]]
    max_tokens: Optional[int]


ScriptItem = LLMResponse | BaseException
RoleHandler = Callable[[CallRecord], ScriptItem]


class ScriptedLLMProvider:
    """Deterministic offline LLM double separating Strategist and Worker calls."""

    def __init__(
        self,
        *,
        strategist_script: Optional[list[ScriptItem]] = None,
        worker_script: Optional[list[ScriptItem]] = None,
        strategist_handler: Optional[RoleHandler] = None,
        worker_handler: Optional[RoleHandler] = None,
        model: str = "test-model",
        budget_breaker: Optional[BudgetCircuitBreaker] = None,
        self_record_budget: bool = False,
    ) -> None:
        self.model = model
        self.budget_breaker = budget_breaker
        self._self_record_budget = self_record_budget
        self._strategist_script = list(strategist_script or [])
        self._worker_script = list(worker_script or [])
        self._strategist_handler = strategist_handler
        self._worker_handler = worker_handler
        self.calls: list[CallRecord] = []
        self.clear_memory_calls = 0

    def _classify_role(self, system_prompt: str, tools: Optional[list[Tool]]) -> str:
        if tools is None and "Strategist" in system_prompt:
            return "strategist"
        if tools is None and "final handoff report" in system_prompt:
            return "worker_closing"
        return "worker"

    @property
    def strategist_calls(self) -> list[CallRecord]:
        return [c for c in self.calls if c.role == "strategist"]

    @property
    def worker_calls(self) -> list[CallRecord]:
        return [c for c in self.calls if c.role == "worker"]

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

        role = self._classify_role(system_prompt, tools)
        record = CallRecord(
            call_index=len(self.calls),
            role=role,
            system_prompt=system_prompt,
            messages=[dict(m) for m in messages],
            tool_names=[t.name for t in tools] if tools is not None else None,
            max_tokens=max_tokens,
        )
        self.calls.append(record)

        item: ScriptItem
        if role == "strategist":
            if self._strategist_handler is not None:
                item = self._strategist_handler(record)
            elif self._strategist_script:
                item = self._strategist_script.pop(0)
            else:
                raise RuntimeError("ScriptedLLMProvider ran out of strategist responses")
        else:
            if self._worker_handler is not None:
                item = self._worker_handler(record)
            elif self._worker_script:
                item = self._worker_script.pop(0)
            else:
                raise RuntimeError("ScriptedLLMProvider ran out of worker responses")

        if isinstance(item, BaseException):
            raise item

        if self.budget_breaker is not None and self._self_record_budget:
            usage = item.usage or {}
            self.budget_breaker.record_call(
                model=item.model or self.model,
                prompt_tokens=int(usage.get("prompt_tokens", 0)),
                completion_tokens=int(usage.get("completion_tokens", 0)),
                count_step=True,
                source=role,
            )
        return item


def _usage(prompt: int = 100, completion: int = 0) -> dict[str, int]:
    return {
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }


def _resp(
    content: str,
    *,
    tool_calls: Optional[list[Any]] = None,
    prompt_tokens: int = 100,
    completion_tokens: int = 0,
) -> LLMResponse:
    return LLMResponse(
        content=content,
        tool_calls=tool_calls,
        usage=_usage(prompt_tokens, completion_tokens),
        model="test-model",
        finish_reason="tool_calls" if tool_calls else "stop",
    )


def _make_pricing_breaker(
    *, max_cost_usd: float = 50.0, max_steps: int = 500, rate_per_million: float = 1000.0
) -> BudgetCircuitBreaker:
    return BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=max_cost_usd, max_steps=max_steps),
        pricing_table=PricingTable(
            inline_rates={
                "test-model": ModelRate(
                    input_per_million=rate_per_million,
                    output_per_million=rate_per_million,
                )
            }
        ),
    )


def _task_spec_json(
    *,
    host: str = "10.10.10.10",
    phase: str = "recon",
    objective: str,
    profile: str = "default",
    depends_on: Optional[list[str]] = None,
    priority: int = 50,
    max_steps: int = 15,
    max_cost_usd: float = 5.0,
) -> dict[str, Any]:
    return {
        "host": host,
        "phase": phase,
        "tool_profile": profile,
        "objective": objective,
        "acceptance_criteria": [f"Complete {phase} objective"],
        "depends_on": [] if depends_on is None else depends_on,
        "priority": priority,
        "max_steps": max_steps,
        "max_cost_usd": max_cost_usd,
        "max_attempts": 3,
    }


def _worker_done_json(
    summary: str,
    *,
    status: str = "completed",
    new_facts_count: int = 1,
    suggested_next_vectors: Optional[list[str]] = None,
    failed_attempts: Optional[list[dict[str, Any]]] = None,
) -> str:
    return json.dumps(
        {
            "status": status,
            "summary": summary,
            "new_facts_count": new_facts_count,
            "failed_attempts": [] if failed_attempts is None else failed_attempts,
            "suggested_next_vectors": (
                [] if suggested_next_vectors is None else suggested_next_vectors
            ),
            "steps_used": 0,
            "cost_used_usd": 0.0,
        }
    )


def _make_fact_tool(fact_store: FactStore) -> Tool:
    async def _exec(args: dict[str, Any], runtime: Any) -> str:
        del runtime
        kind = str(args.get("kind", "host"))
        host = str(args.get("host", "10.10.10.10"))
        if kind == "service":
            fact_store.upsert_service(
                host, int(args.get("port", 80)), service=str(args.get("service", "http"))
            )
            return f"Recorded service on {host}:{args.get('port', 80)}"
        if kind == "finding":
            fact_store.upsert_finding(
                title=str(args.get("title", "Verified Issue")),
                severity=str(args.get("severity", "high")),
                target=host,
                verified=True,
                evidence_cmd=str(args.get("cmd", "verify")),
                evidence_output=str(args.get("output", "confirmed")),
            )
            return f"Recorded finding {args.get('title')}"
        fact_store.upsert_host(host, os="Linux")
        return f"Recorded host {host}"

    return Tool(
        name="record_fact",
        description="Persist structured facts in FactStore.",
        schema=ToolSchema(
            properties={
                "kind": {"type": "string"},
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "service": {"type": "string"},
                "title": {"type": "string"},
                "severity": {"type": "string"},
                "cmd": {"type": "string"},
                "output": {"type": "string"},
            },
            required=[],
        ),
        execute_fn=_exec,
        category="utility",
    )


def _make_flaky_tool() -> Tool:
    async def _exec(args: dict[str, Any], runtime: Any) -> str:
        del runtime
        mode = str(args.get("mode", "fail"))
        if mode == "fail":
            return "ERROR: exit code 1 - WAF blocked request"
        return "SUCCESS: alternate endpoint granted access"

    return Tool(
        name="probe_web",
        description="Probe web endpoint.",
        schema=ToolSchema(properties={"mode": {"type": "string"}}, required=[]),
        execute_fn=_exec,
        category="web",
    )


def _build_runner(
    *,
    db_path: Path,
    workspace_dir: Path,
    llm: ScriptedLLMProvider,
    tools: list[Tool],
    budget_breaker: Optional[BudgetCircuitBreaker] = None,
    runner_config: Optional[RunnerConfig] = None,
    worker_config: Optional[WorkerConfig] = None,
) -> tuple[OrchestratorDB, FactStore, CampaignRunner]:
    db = OrchestratorDB(db_path)
    fact_store = FactStore(db_path)
    sm = TaskStateMachine(db)
    art_store = ArtifactStore(db, workspace_dir)
    snapshot_builder = SnapshotBuilder(db, fact_store)
    strategist = Strategist(
        db=db,
        llm=llm,
        state_machine=sm,
        budget_breaker=budget_breaker,
        config=StrategistConfig(max_repair_retries=2),
    )
    worker = EphemeralWorker(
        db=db,
        state_machine=sm,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=tools,
        artifact_store=art_store,
        budget_breaker=budget_breaker,
        fact_store=fact_store,
        scope=["10.10.10.10", "10.10.10.0/24"],
        config=worker_config,
    )
    runner = CampaignRunner(
        db=db,
        strategist=strategist,
        worker=worker,
        state_machine=sm,
        snapshot_builder=snapshot_builder,
        fact_store=fact_store,
        budget_breaker=budget_breaker,
        config=runner_config,
    )
    return db, fact_store, runner


async def test_e2e_scenario_1_happy_path_multiphase(tmp_path: Path) -> None:
    """Scenario 1: recon -> web -> exploit -> privesc -> finish with clean worker histories."""
    db_path = tmp_path / "campaign.db"
    breaker = _make_pricing_breaker(max_cost_usd=50.0, max_steps=100, rate_per_million=1000.0)
    phases = [
        ("recon", "MARKER_RECON_ALPHA"),
        ("web", "MARKER_WEB_BETA"),
        ("exploit", "MARKER_EXPLOIT_GAMMA"),
        ("privesc", "MARKER_PRIVESC_DELTA"),
    ]
    strategist_script: list[ScriptItem] = [
        _resp(
            json.dumps(
                {
                    "action": "dispatch",
                    "rationale": f"Run {phase} phase.",
                    "new_tasks": [
                        _task_spec_json(phase=phase, objective=f"Execute {phase} ({marker})")
                    ],
                }
            ),
            prompt_tokens=100,
        )
        for phase, marker in phases
    ]
    strategist_script.append(
        _resp(
            json.dumps({"action": "finish", "rationale": "All phases verified."}),
            prompt_tokens=100,
        )
    )

    worker_script: list[ScriptItem] = [
        # recon
        _resp("", tool_calls=[_tc("c1", "record_fact", {"kind": "service", "port": 80, "service": "http"})]),
        _resp(_worker_done_json("Recon complete.", suggested_next_vectors=["web-enum"])),
        # web
        _resp("", tool_calls=[_tc("c2", "record_fact", {"kind": "finding", "title": "SQLi Login", "severity": "high"})]),
        _resp(_worker_done_json("Web SQLi found.", suggested_next_vectors=["exploit-sqli"])),
        # exploit
        _resp("", tool_calls=[_tc("c3", "record_fact", {"kind": "finding", "title": "Web Shell", "severity": "critical"})]),
        _resp(_worker_done_json("Initial foothold achieved.", suggested_next_vectors=["privesc-sudo"])),
        # privesc
        _resp("", tool_calls=[_tc("c4", "record_fact", {"kind": "finding", "title": "Root Access", "severity": "critical"})]),
        _resp(_worker_done_json("Root verified.")),
    ]

    llm = ScriptedLLMProvider(
        strategist_script=strategist_script,
        worker_script=worker_script,
        budget_breaker=breaker,
    )
    fact_store = FactStore(db_path)
    db, fact_store, runner = _build_runner(
        db_path=db_path,
        workspace_dir=tmp_path / "workspace",
        llm=llm,
        tools=[_make_fact_tool(fact_store)],
        budget_breaker=breaker,
    )
    try:
        spec = CampaignSpec(
            name="Multi-Phase Happy Path",
            objective="Achieve verified root access on 10.10.10.10.",
            target_scope=["10.10.10.10"],
            max_cost_usd=25.0,
            max_steps=50,
        )
        result = await runner.start_campaign(spec)

        assert result.campaign.status is CampaignStatus.COMPLETED
        assert result.interrupted is False
        assert result.planner_cycles == 5
        assert result.tasks_executed == 4

        tasks = db.list_tasks(result.campaign.id)
        assert len(tasks) == 4
        assert {t.phase for t in tasks} == {
            TaskPhase.RECON,
            TaskPhase.WEB,
            TaskPhase.EXPLOIT,
            TaskPhase.PRIVESC,
        }
        assert all(t.status is TaskStatus.COMPLETED for t in tasks)

        # Strategist never received tools and snapshots stayed <= 2,100 tokens.
        assert len(llm.strategist_calls) == 5
        for sc in llm.strategist_calls:
            assert sc.tool_names is None
            assert estimate_tokens(sc.messages[0]["content"]) <= 2100

        # Every worker started with a completely isolated history (no prior task marker leaked).
        first_worker_turns = [c for c in llm.worker_calls if len(c.messages) == 1]
        assert len(first_worker_turns) == 4
        markers = [m for _, m in phases]
        for idx, turn in enumerate(first_worker_turns):
            prompt_text = turn.messages[0]["content"]
            assert markers[idx] in prompt_text
            for other_idx, other_marker in enumerate(markers):
                if other_idx != idx:
                    assert other_marker not in prompt_text

        # Exact campaign usage totals: 5 strategist calls + 8 worker calls = 13 calls * $0.10 = $1.30.
        assert result.campaign.steps_used == 13
        assert result.campaign.cost_used_usd == pytest.approx(1.30)
        assert breaker.snapshot().total_steps == 13
        assert breaker.snapshot().total_cost_usd == pytest.approx(1.30)

        # Real facts persisted in FactStore.
        summary = fact_store.get_summary()
        assert summary["services"] >= 1
        assert summary["findings_verified"] == 3
    finally:
        db.close()


async def test_e2e_scenario_2_pivot_on_negative_memory(tmp_path: Path) -> None:
    """Scenario 2: Worker A loops -> StuckBreaker -> failed_attempts -> Strategist pivots to Worker B."""
    db_path = tmp_path / "pivot.db"
    breaker = _make_pricing_breaker(max_cost_usd=50.0, max_steps=100)
    captured_strategist_prompts: list[str] = []

    def _strat_handler(rec: CallRecord) -> LLMResponse:
        prompt = rec.messages[0]["content"]
        captured_strategist_prompts.append(prompt)
        if len(captured_strategist_prompts) == 1:
            return _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Try primary vector on web.",
                        "new_tasks": [
                            _task_spec_json(
                                phase="web",
                                objective="Vector A: probe primary endpoint",
                                max_steps=10,
                            )
                        ],
                    }
                )
            )
        if len(captured_strategist_prompts) == 2:
            # Verify negative memory from Worker A reached Strategist snapshot!
            assert "Negative Memory" in prompt
            assert "probe_web" in prompt
            assert "WAF blocked" in prompt
            return _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Pivot away from blocked primary endpoint to alternate vector.",
                        "new_tasks": [
                            _task_spec_json(
                                phase="web",
                                objective="Vector B: probe alternate endpoint",
                                max_steps=10,
                            )
                        ],
                    }
                )
            )
        return _resp(json.dumps({"action": "finish", "rationale": "Alternate vector succeeded."}))

    worker_script: list[ScriptItem] = [
        # Worker A repeats identical failing call 3x -> StuckBreaker aborts on 3rd!
        _resp("", tool_calls=[_tc("a1", "probe_web", {"mode": "fail"})]),
        _resp("", tool_calls=[_tc("a2", "probe_web", {"mode": "fail"})]),
        _resp("", tool_calls=[_tc("a3", "probe_web", {"mode": "fail"})]),
        # Worker A closing synthesis
        _resp(
            _worker_done_json(
                "Blocked by WAF after 3 attempts.",
                status="stuck",
                new_facts_count=0,
                failed_attempts=[
                    {
                        "host": "10.10.10.10",
                        "service": "probe_web",
                        "technique": "primary-waf-vector",
                        "reason": "WAF blocked repeated requests",
                    }
                ],
            )
        ),
        # Worker B succeeds via alternate vector
        _resp("", tool_calls=[_tc("b1", "probe_web", {"mode": "alt"})]),
        _resp(_worker_done_json("Alternate endpoint succeeded.", new_facts_count=0)),
    ]

    llm = ScriptedLLMProvider(
        strategist_handler=_strat_handler,
        worker_script=worker_script,
        budget_breaker=breaker,
    )
    db, _, runner = _build_runner(
        db_path=db_path,
        workspace_dir=tmp_path / "workspace",
        llm=llm,
        tools=[_make_flaky_tool()],
        budget_breaker=breaker,
        worker_config=WorkerConfig(
            stuck_config=StuckBreakerConfig(
                max_steps=10, warn_on_repeat_count=2, abort_on_repeat_count=3
            )
        ),
    )
    try:
        spec = CampaignSpec(
            name="Pivot Campaign",
            objective="Find working web vector on 10.10.10.10.",
            target_scope=["10.10.10.10"],
            max_cost_usd=20.0,
            max_steps=50,
        )
        result = await runner.start_campaign(spec)

        assert result.campaign.status is CampaignStatus.COMPLETED
        assert result.tasks_executed == 2
        tasks = sorted(db.list_tasks(result.campaign.id), key=lambda t: t.created_at)
        assert tasks[0].status is TaskStatus.STUCK
        assert tasks[1].status is TaskStatus.COMPLETED

        failures = db.list_failed_attempts(result.campaign.id)
        assert len(failures) >= 1
        assert any("WAF blocked" in f.reason for f in failures)
    finally:
        db.close()


async def test_e2e_scenario_3_crash_and_cold_restart_keyboard_interrupt_and_hard_crash(
    tmp_path: Path,
) -> None:
    """Scenario 3: KeyboardInterrupt pause + cold restart AND hard-crash RUNNING recovery."""
    db_path = tmp_path / "resume.db"
    workspace = tmp_path / "workspace"
    campaign_id = "camp-resume-01"

    # --- Phase A: Tasks 1 & 2 complete; Task 3 raises KeyboardInterrupt mid-run ---
    llm_phase_a = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Dispatch 3 ordered tasks.",
                        "new_tasks": [
                            _task_spec_json(phase="recon", objective="T1", priority=90),
                            _task_spec_json(phase="enum", objective="T2", priority=80),
                            _task_spec_json(phase="web", objective="T3", priority=70),
                        ],
                    }
                )
            )
        ],
        worker_script=[
            _resp(_worker_done_json("T1 finished.", new_facts_count=0)),
            _resp(_worker_done_json("T2 finished.", new_facts_count=0)),
            KeyboardInterrupt("Simulated Ctrl+C mid-task-3"),
        ],
    )
    db_a, _, runner_a = _build_runner(
        db_path=db_path,
        workspace_dir=workspace,
        llm=llm_phase_a,
        tools=[],
        runner_config=RunnerConfig(close_db_on_interrupt=True),
    )
    res_a = await runner_a.start_campaign(
        CampaignSpec(
            name="Resume Test",
            objective="Finish all 3 tasks across restart.",
            target_scope=["10.10.10.10"],
            max_cost_usd=20.0,
            max_steps=50,
        ),
        campaign_id=campaign_id,
    )
    assert res_a.interrupted is True
    assert res_a.campaign.status is CampaignStatus.PAUSED
    db_a.close()

    # Check WAL / DB integrity immediately after interrupt.
    conn = sqlite3.connect(str(db_path))
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()
        assert integrity is not None and integrity[0] == "ok"
    finally:
        conn.close()

    # Inspect task states: T1, T2 completed; T3 interrupted.
    check_db = OrchestratorDB(db_path)
    try:
        tasks_mid = {t.objective: t for t in check_db.list_tasks(campaign_id)}
        assert tasks_mid["T1"].status is TaskStatus.COMPLETED
        assert tasks_mid["T1"].attempts == 1
        assert tasks_mid["T2"].status is TaskStatus.COMPLETED
        assert tasks_mid["T2"].attempts == 1
        assert tasks_mid["T3"].status is TaskStatus.INTERRUPTED
        assert tasks_mid["T3"].attempts == 1
    finally:
        check_db.close()

    # --- Phase B: Simulate hard crash (Task 3 left directly in RUNNING in SQLite) ---
    crash_conn = sqlite3.connect(str(db_path))
    try:
        crash_conn.execute(
            "UPDATE tasks SET status = 'running' WHERE campaign_id = ? AND objective = 'T3'",
            (campaign_id,),
        )
        crash_conn.commit()
    finally:
        crash_conn.close()

    # --- Phase C: Instantiate brand-new runner on the same SQLite file & resume ---
    llm_phase_c = ScriptedLLMProvider(
        strategist_script=[
            _resp(json.dumps({"action": "finish", "rationale": "All 3 tasks complete."}))
        ],
        worker_script=[
            _resp(_worker_done_json("T3 resumed and completed.", new_facts_count=0)),
        ],
    )
    db_c, _, runner_c = _build_runner(
        db_path=db_path,
        workspace_dir=workspace,
        llm=llm_phase_c,
        tools=[],
    )
    try:
        res_c = await runner_c.resume_campaign(campaign_id)
        assert res_c.campaign.status is CampaignStatus.COMPLETED
        assert res_c.interrupted is False
        assert res_c.tasks_executed == 1

        tasks_end = {t.objective: t for t in db_c.list_tasks(campaign_id)}
        assert tasks_end["T1"].attempts == 1
        assert tasks_end["T2"].attempts == 1
        assert tasks_end["T3"].attempts == 2
        assert tasks_end["T3"].status is TaskStatus.COMPLETED

        # Verify reconcile_crash audit event fired for the hard-crash RUNNING row.
        ev_types = {e.event_type for e in db_c.list_task_events(campaign_id)}
        assert "reconciled_crash" in ev_types
    finally:
        db_c.close()


async def test_e2e_scenario_4_global_budget_brake(tmp_path: Path) -> None:
    """Scenario 4: Budget exhausts mid-Task 2 -> BUDGET_EXCEEDED with zero extra LLM calls."""
    db_path = tmp_path / "budget.db"
    # Each call of 100 prompt tokens costs $0.10 at rate=$1000/1M.
    # Cap = $0.30 -> Call 1: Strategist ($0.10), Call 2: Worker T1 ($0.20),
    # Call 3: Worker T2 step 1 ($0.30) -> next pre-call trips breaker!
    breaker = _make_pricing_breaker(max_cost_usd=0.30, max_steps=50, rate_per_million=1000.0)
    llm = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Run 2 tasks.",
                        "new_tasks": [
                            _task_spec_json(phase="recon", objective="T1", priority=90),
                            _task_spec_json(phase="web", objective="T2", priority=80),
                        ],
                    }
                ),
                prompt_tokens=100,
            ),
            # Must NEVER be reached:
            _resp(json.dumps({"action": "finish", "rationale": "unreachable"}), prompt_tokens=100),
        ],
        worker_script=[
            # T1 completes on call 2 ($0.20 cumulative)
            _resp(_worker_done_json("T1 ok.", new_facts_count=0), prompt_tokens=100),
            # T2 runs tool on call 3 ($0.30 cumulative -> exhausted before call 4!)
            _resp("", tool_calls=[_tc("x1", "probe_web", {"mode": "alt"})], prompt_tokens=100),
            # Must NEVER be reached:
            _resp(_worker_done_json("unreachable", new_facts_count=0), prompt_tokens=100),
        ],
        budget_breaker=breaker,
    )
    db, _, runner = _build_runner(
        db_path=db_path,
        workspace_dir=tmp_path / "workspace",
        llm=llm,
        tools=[_make_flaky_tool()],
        budget_breaker=breaker,
    )
    try:
        spec = CampaignSpec(
            name="Budget Brake Test",
            objective="Test hard stop.",
            target_scope=["10.10.10.10"],
            max_cost_usd=0.30,
            max_steps=50,
        )
        result = await runner.start_campaign(spec)

        assert result.campaign.status is CampaignStatus.BUDGET_EXCEEDED
        assert len(llm.calls) == 3
        assert result.campaign.cost_used_usd == pytest.approx(0.30)

        tasks = {t.objective: t for t in db.list_tasks(result.campaign.id)}
        assert tasks["T1"].status is TaskStatus.COMPLETED
        assert tasks["T2"].status is TaskStatus.INTERRUPTED

        # Attempting resume must make zero additional LLM calls.
        resumed = await runner.resume_campaign(result.campaign.id)
        assert resumed.campaign.status is CampaignStatus.BUDGET_EXCEEDED
        assert len(llm.calls) == 3
    finally:
        db.close()


async def test_e2e_scenario_5_broken_strategist_json_recover_and_abort(tmp_path: Path) -> None:
    """Scenario 5: (5a) self-repair on retry -> COMPLETED; (5b) 3 broken JSONs -> FAILED."""
    # 5a: recovery on retry 2
    db_a_path = tmp_path / "s5a.db"
    llm_a = ScriptedLLMProvider(
        strategist_script=[
            _resp("{bad json on attempt 1", prompt_tokens=50),
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Recovered and dispatching.",
                        "new_tasks": [_task_spec_json(phase="recon", objective="T1")],
                    }
                ),
                prompt_tokens=50,
            ),
            _resp(json.dumps({"action": "finish", "rationale": "Done."}), prompt_tokens=50),
        ],
        worker_script=[_resp(_worker_done_json("T1 ok.", new_facts_count=0), prompt_tokens=50)],
    )
    db_a, _, runner_a = _build_runner(
        db_path=db_a_path,
        workspace_dir=tmp_path / "ws_a",
        llm=llm_a,
        tools=[],
    )
    try:
        res_a = await runner_a.start_campaign(
            CampaignSpec(
                name="S5a Recover",
                objective="Test JSON repair.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
            )
        )
        assert res_a.campaign.status is CampaignStatus.COMPLETED
        assert res_a.planner_cycles == 2
        assert len(llm_a.strategist_calls) == 3
    finally:
        db_a.close()

    # 5b: 3 consecutive broken JSONs -> fail-closed FAILED with zero dirty tasks/events
    db_b_path = tmp_path / "s5b.db"
    breaker_b = _make_pricing_breaker(max_cost_usd=10.0, rate_per_million=1000.0)
    llm_b = ScriptedLLMProvider(
        strategist_script=[
            _resp("broken-1", prompt_tokens=50),
            _resp("broken-2", prompt_tokens=50),
            _resp('{"action": "bad"}', prompt_tokens=50),
        ],
        budget_breaker=breaker_b,
    )
    db_b, _, runner_b = _build_runner(
        db_path=db_b_path,
        workspace_dir=tmp_path / "ws_b",
        llm=llm_b,
        tools=[],
        budget_breaker=breaker_b,
    )
    try:
        res_b = await runner_b.start_campaign(
            CampaignSpec(
                name="S5b Fail-Closed",
                objective="Test abort on broken JSON.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
            )
        )
        assert res_b.campaign.status is CampaignStatus.FAILED
        assert "strategist_schema_error" in res_b.stop_reason
        assert len(llm_b.strategist_calls) == 3
        assert db_b.list_tasks(res_b.campaign.id) == []
        assert db_b.list_task_events(res_b.campaign.id) == []
        # Failed strategist call costs are still recorded on the campaign!
        assert res_b.campaign.steps_used == 3
        assert res_b.campaign.cost_used_usd == pytest.approx(0.15)
    finally:
        db_b.close()


async def test_runner_deadlock_guard_abort_and_max_planner_cycles(tmp_path: Path) -> None:
    """Runner terminates cleanly on empty dispatch deadlock, abort, and max_planner_cycles."""
    # 1. Deadlock: strategist keeps emitting dispatch with no runnable tasks.
    db_dl_path = tmp_path / "deadlock.db"
    llm_dl = ScriptedLLMProvider(
        strategist_script=[
            _resp(json.dumps({"action": "dispatch", "rationale": "empty 1"})),
            _resp(json.dumps({"action": "dispatch", "rationale": "empty 2"})),
        ]
    )
    db_dl, _, runner_dl = _build_runner(
        db_path=db_dl_path,
        workspace_dir=tmp_path / "ws_dl",
        llm=llm_dl,
        tools=[],
        runner_config=RunnerConfig(max_empty_dispatches=2),
    )
    try:
        res_dl = await runner_dl.start_campaign(
            CampaignSpec(
                name="Deadlock",
                objective="Should detect deadlock.",
                target_scope=["10.10.10.10"],
                max_cost_usd=5.0,
            )
        )
        assert res_dl.campaign.status is CampaignStatus.FAILED
        assert "deadlock" in res_dl.stop_reason
        assert res_dl.planner_cycles == 2
    finally:
        db_dl.close()

    # 2. Explicit abort action.
    db_ab_path = tmp_path / "abort.db"
    llm_ab = ScriptedLLMProvider(
        strategist_script=[
            _resp(json.dumps({"action": "abort", "rationale": "Target unreachable."}))
        ]
    )
    db_ab, _, runner_ab = _build_runner(
        db_path=db_ab_path,
        workspace_dir=tmp_path / "ws_ab",
        llm=llm_ab,
        tools=[],
    )
    try:
        res_ab = await runner_ab.start_campaign(
            CampaignSpec(
                name="Abort",
                objective="Should abort cleanly.",
                target_scope=["10.10.10.10"],
                max_cost_usd=5.0,
            )
        )
        assert res_ab.campaign.status is CampaignStatus.FAILED
        assert "strategist_abort" in res_ab.stop_reason
    finally:
        db_ab.close()

    # 3. max_planner_cycles cap reached.
    db_mc_path = tmp_path / "max_cycles.db"
    llm_mc = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "cycle 1",
                        "new_tasks": [_task_spec_json(phase="recon", objective="T1")],
                    }
                )
            )
        ],
        worker_script=[_resp(_worker_done_json("T1 ok.", new_facts_count=1))],
    )
    db_mc, _, runner_mc = _build_runner(
        db_path=db_mc_path,
        workspace_dir=tmp_path / "ws_mc",
        llm=llm_mc,
        tools=[],
        runner_config=RunnerConfig(max_planner_cycles=1),
    )
    try:
        res_mc = await runner_mc.start_campaign(
            CampaignSpec(
                name="Max Cycles",
                objective="Cap planner cycles.",
                target_scope=["10.10.10.10"],
                max_cost_usd=5.0,
            )
        )
        assert res_mc.campaign.status is CampaignStatus.FAILED
        assert "max_planner_cycles" in res_mc.stop_reason
        assert res_mc.planner_cycles == 1
    finally:
        db_mc.close()


async def test_runner_config_limits_wal_checkpoint_and_error_paths(
    tmp_path: Path,
) -> None:
    """Cover RunnerConfig validation, limits, worker_factory, WAL pause, and strategist errors."""
    from orchestrator.state_machine import CampaignNotFoundError, DependencyCycleError
    from orchestrator.strategist import StrategistBudgetExceededError
    from pentestagent.llm.budget import BudgetExceededError

    # RunnerConfig validation.
    for bad_kwargs in (
        {"max_planner_cycles": 0},
        {"max_total_steps": 0},
        {"max_cost_usd": 0.0},
        {"max_cost_usd": True},
        {"max_cost_usd": float("nan")},
        {"max_empty_dispatches": 0},
    ):
        with pytest.raises(ValueError):
            RunnerConfig(**bad_kwargs)  # type: ignore[arg-type]

    db_path = tmp_path / "edge_runner.db"
    db = OrchestratorDB(db_path)
    sm = TaskStateMachine(db)
    art_store = ArtifactStore(db, tmp_path / "ws")
    fact_store = FactStore(db_path)
    llm = ScriptedLLMProvider()
    strategist = Strategist(db=db, llm=llm, state_machine=sm)
    try:
        with pytest.raises(ValueError):
            CampaignRunner(db=db, strategist=strategist)

        # Resume missing campaign.
        dummy_worker = EphemeralWorker(
            db=db, state_machine=sm, llm=llm, runtime=_FakeRuntime(), tools=[], artifact_store=art_store
        )
        runner = CampaignRunner(db=db, strategist=strategist, worker=dummy_worker)
        with pytest.raises(CampaignNotFoundError):
            await runner.resume_campaign("camp-missing")

        # CampaignRunner with worker_factory and KeyboardInterrupt keeping DB open (WAL checkpoint + reraise).
        llm_ki = ScriptedLLMProvider(
            strategist_script=[
                _resp(
                    json.dumps(
                        {
                            "action": "dispatch",
                            "rationale": "dispatch 1",
                            "new_tasks": [_task_spec_json(objective="KI task")],
                        }
                    )
                )
            ],
            worker_script=[KeyboardInterrupt("ctrl-c")],
        )
        strat_ki = Strategist(db=db, llm=llm_ki, state_machine=sm)
        runner_ki = CampaignRunner(
            db=db,
            strategist=strat_ki,
            worker_factory=lambda _task: EphemeralWorker(
                db=db,
                state_machine=sm,
                llm=llm_ki,
                runtime=_FakeRuntime(),
                tools=[],
                artifact_store=art_store,
            ),
            fact_store=fact_store,
            config=RunnerConfig(
                close_db_on_interrupt=False,
                reraise_interrupt=True,
                max_total_steps=50,
                max_cost_usd=10.0,
            ),
        )
        with pytest.raises(KeyboardInterrupt):
            await runner_ki.start_campaign(
                CampaignSpec(
                    name="KI Reraise",
                    objective="Test checkpoint + reraise.",
                    target_scope=["10.10.10.10"],
                    max_cost_usd=20.0,
                    max_steps=100,
                ),
                campaign_id="camp-ki-reraise",
            )
        paused = db.get_campaign("camp-ki-reraise")
        assert paused is not None and paused.status is CampaignStatus.PAUSED

        # Campaign already at max_steps via RunnerConfig.max_total_steps=1.
        llm_steps = ScriptedLLMProvider(
            strategist_script=[
                _resp(
                    json.dumps(
                        {
                            "action": "dispatch",
                            "rationale": "1 step",
                            "new_tasks": [_task_spec_json(objective="S1")],
                        }
                    ),
                    prompt_tokens=10,
                )
            ]
        )
        runner_steps = CampaignRunner(
            db=db,
            strategist=Strategist(db=db, llm=llm_steps, state_machine=sm),
            worker=dummy_worker,
            config=RunnerConfig(max_total_steps=1),
        )
        res_steps = await runner_steps.start_campaign(
            CampaignSpec(
                name="Step Limit",
                objective="Hit max_total_steps after strategist.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
                max_steps=100,
            )
        )
        assert res_steps.campaign.status is CampaignStatus.BUDGET_EXCEEDED

        # Budget tripped on strategist retry (StrategistBudgetExceededError).
        breaker_s = _make_pricing_breaker(max_cost_usd=0.10, rate_per_million=1000.0)
        llm_s = ScriptedLLMProvider(
            strategist_script=[
                _resp("{broken", prompt_tokens=100),
                _resp(json.dumps({"action": "finish", "rationale": "never"}), prompt_tokens=100),
            ],
            budget_breaker=breaker_s,
        )
        runner_s = CampaignRunner(
            db=db,
            strategist=Strategist(db=db, llm=llm_s, state_machine=sm, budget_breaker=breaker_s),
            worker=dummy_worker,
            budget_breaker=breaker_s,
        )
        res_s = await runner_s.start_campaign(
            CampaignSpec(
                name="Strategist Budget Trip",
                objective="Trip on repair retry.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
            )
        )
        assert res_s.campaign.status is CampaignStatus.BUDGET_EXCEEDED
        assert res_s.campaign.steps_used == 1
        assert res_s.campaign.cost_used_usd == pytest.approx(0.10)

        # Pre-exceeded breaker stops before calling strategist.
        runner_pre = CampaignRunner(
            db=db,
            strategist=strategist,
            worker=dummy_worker,
            budget_breaker=breaker_s,
        )
        res_pre = await runner_pre.start_campaign(
            CampaignSpec(
                name="Pre Exceeded",
                objective="Already exhausted.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
            )
        )
        assert res_pre.campaign.status is CampaignStatus.BUDGET_EXCEEDED

        # Plain BudgetExceededError and OrchestratorStateError from strategist.
        class _RaisingStrategist:
            def __init__(self, exc: Exception) -> None:
                self._exc = exc

            async def plan_and_apply(self, campaign_id: str, snapshot_text: str) -> Any:
                del campaign_id, snapshot_text
                raise self._exc

        runner_bexc = CampaignRunner(
            db=db,
            strategist=_RaisingStrategist(  # type: ignore[arg-type]
                BudgetExceededError(
                    limit_type="cost",
                    reason="plain budget exc",
                    snapshot=breaker_s.snapshot(),
                )
            ),
            worker=dummy_worker,
        )
        res_bexc = await runner_bexc.start_campaign(
            CampaignSpec(
                name="Plain Budget Exc",
                objective="Test fallback.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
            )
        )
        assert res_bexc.campaign.status is CampaignStatus.BUDGET_EXCEEDED

        runner_state = CampaignRunner(
            db=db,
            strategist=_RaisingStrategist(DependencyCycleError(["a", "b"])),  # type: ignore[arg-type]
            worker=dummy_worker,
        )
        res_state = await runner_state.start_campaign(
            CampaignSpec(
                name="State Exc",
                objective="Test cycle error handling.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
            )
        )
        assert res_state.campaign.status is CampaignStatus.FAILED
        assert "strategist_state_error" in res_state.stop_reason

        # Also test direct StrategistBudgetExceededError type import works cleanly.
        assert issubclass(StrategistBudgetExceededError, BudgetExceededError)

        # Cover _record_campaign_event anchor fallback when tasks exist and anchor_task_id=None.
        runner._record_campaign_event(
            "camp-ki-reraise",
            "manual_audit",
            reason="anchor lookup test",
            anchor_task_id=None,
        )
        # Cover campaign.cost_used_usd >= eff_cost check directly.
        c_cost = db.create_campaign(
            CampaignSpec(
                name="Cost Cap Direct",
                objective="Hit direct cost check.",
                target_scope=["10.10.10.10"],
                max_cost_usd=0.05,
                max_steps=100,
            )
        )
        db.record_campaign_usage(c_cost.id, delta_steps=1, delta_cost_usd=0.10)
        res_cost = await runner.resume_campaign(c_cost.id)
        assert res_cost.campaign.status is CampaignStatus.BUDGET_EXCEEDED
        assert "campaign_max_cost_exceeded" in res_cost.stop_reason
    finally:
        db.close()


async def test_runner_drains_pending_batch_before_replanning_on_completed_facts(
    tmp_path: Path,
) -> None:
    """Completed tasks recording facts drain the queued batch; non-completed triggers replan."""
    # Sub-case 1: 3 completed tasks recording facts & suggested_next_vectors -> 2 planner cycles
    db_path = tmp_path / "batch_drain.db"
    breaker = _make_pricing_breaker(max_cost_usd=50.0, max_steps=100)
    llm = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Dispatch 3 independent recon tasks.",
                        "new_tasks": [
                            _task_spec_json(phase="recon", objective="T1", priority=90),
                            _task_spec_json(phase="recon", objective="T2", priority=80),
                            _task_spec_json(phase="recon", objective="T3", priority=70),
                        ],
                    }
                )
            ),
            _resp(json.dumps({"action": "finish", "rationale": "Batch complete."})),
        ],
        worker_script=[
            _resp(_worker_done_json("T1 ok.", new_facts_count=1, suggested_next_vectors=["follow-up-1"])),
            _resp(_worker_done_json("T2 ok.", new_facts_count=1, suggested_next_vectors=["follow-up-2"])),
            _resp(_worker_done_json("T3 ok.", new_facts_count=1, suggested_next_vectors=["follow-up-3"])),
        ],
        budget_breaker=breaker,
    )
    db, _, runner = _build_runner(
        db_path=db_path,
        workspace_dir=tmp_path / "ws_drain",
        llm=llm,
        tools=[],
        budget_breaker=breaker,
    )
    try:
        res = await runner.start_campaign(
            CampaignSpec(
                name="Batch Drain",
                objective="Drain queued tasks without redundant replanning.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
                max_steps=50,
            )
        )
        assert res.campaign.status is CampaignStatus.COMPLETED
        assert res.planner_cycles == 2
        assert res.tasks_executed == 3
        assert len(llm.strategist_calls) == 2
    finally:
        db.close()

    # Sub-case 2: T1 ends STUCK while T2 is still pending -> replan fires immediately
    db2_path = tmp_path / "batch_stuck_replan.db"
    breaker2 = _make_pricing_breaker(max_cost_usd=50.0, max_steps=100)
    llm2 = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Dispatch 2 tasks.",
                        "new_tasks": [
                            _task_spec_json(phase="recon", objective="S1", priority=90),
                            _task_spec_json(phase="recon", objective="S2", priority=80),
                        ],
                    }
                )
            ),
            # Strategist gets invoked immediately after S1 is STUCK (before S2 runs)
            _resp(json.dumps({"action": "finish", "rationale": "Pivot/stop after stuck."})),
        ],
        worker_script=[
            _resp(_worker_done_json("S1 stuck.", status="stuck", new_facts_count=0)),
        ],
        budget_breaker=breaker2,
    )
    db2, _, runner2 = _build_runner(
        db_path=db2_path,
        workspace_dir=tmp_path / "ws_stuck",
        llm=llm2,
        tools=[],
        budget_breaker=breaker2,
    )
    try:
        res2 = await runner2.start_campaign(
            CampaignSpec(
                name="Batch Stuck Replan",
                objective="Non-completed task must trigger immediate replan.",
                target_scope=["10.10.10.10"],
                max_cost_usd=10.0,
                max_steps=50,
            )
        )
        assert res2.campaign.status is CampaignStatus.COMPLETED
        assert res2.planner_cycles == 2
        assert res2.tasks_executed == 1
        assert len(llm2.worker_calls) == 1
    finally:
        db2.close()

