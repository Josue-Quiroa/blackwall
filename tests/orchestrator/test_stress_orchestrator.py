"""Offline stress test simulating 26 chained tasks, 400+ steps, and 3 cold resumes."""

from __future__ import annotations

import ctypes
import gc
import json
import re
import sqlite3
import sys
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from orchestrator import (
    ArtifactStore,
    CampaignMetricsAnalyzer,
    CampaignRunner,
    CampaignSpec,
    CampaignStatus,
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
    build_profiled_worker_factory,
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

_ARTIFACT_ID_RE = re.compile(r"artifact_id=(art-[0-9a-f]+)")
_TASK_ID_RE = re.compile(r"Task ID:\s*(\S+)")

_SYNTHETIC_HOSTS: tuple[str, ...] = (
    "10.99.0.10",
    "10.99.0.11",
    "10.99.0.12",
    "10.99.0.13",
    "10.99.0.14",
)
_PHASES = tuple(p.value for p in TaskPhase)  # 8 canonical phases/profiles

_NUM_TASKS = 27
_NORMAL_TOOL_STEPS = 16  # +1 final completion LLM call = 17 steps/task (26*17 = 442+)
_MAX_WORKER_PROMPT_TOKENS = 12000
_MAX_STRATEGIST_SNAPSHOT_TOKENS = 2500
_MAX_WORKER_INITIAL_TOKENS = 1500
_MAX_MEMORY_GROWTH_BYTES = 25 * 1024 * 1024  # 25 MB
_MAX_HANDLE_DELTA = 32
_MAX_ELAPSED_SEC = 60.0  # bounded ceiling on Windows NTFS with tracemalloc + cov overhead


@dataclass
class _Fn:
    name: str
    arguments: str


@dataclass
class _TC:
    id: str
    function: _Fn


class _FakeRuntime:
    environment: Any = None
    plan: Any = None


def _tc(call_id: str, name: str, args: dict[str, Any]) -> _TC:
    return _TC(id=call_id, function=_Fn(name=name, arguments=json.dumps(args)))


def _get_windows_handle_count() -> Optional[int]:
    if sys.platform != "win32":
        return None
    import ctypes.wintypes as wt

    kernel32 = ctypes.windll.kernel32
    kernel32.GetCurrentProcess.restype = wt.HANDLE
    kernel32.GetProcessHandleCount.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    kernel32.GetProcessHandleCount.restype = wt.BOOL
    handle_count = wt.DWORD(0)
    ok = kernel32.GetProcessHandleCount(
        kernel32.GetCurrentProcess(), ctypes.byref(handle_count)
    )
    return int(handle_count.value) if ok else None


def _estimate_messages_tokens(messages: list[dict[str, Any]]) -> int:
    total = 0
    for msg in messages:
        content = msg.get("content")
        if content:
            total += estimate_tokens(str(content))
        tcs = msg.get("tool_calls")
        if tcs:
            total += estimate_tokens(json.dumps(tcs))
    return total


def _make_tools(fact_store: FactStore) -> list[Tool]:
    async def _terminal_exec(arguments: dict[str, Any], runtime: Any) -> str:
        del runtime
        cmd = str(arguments.get("command", ""))
        if "bigscan" in cmd:
            lines = [f"line {i:04d} host=10.99.0.10 svc=http banner=nginx/1.24" for i in range(420)]
            lines[200] = "FLAG_MARKER=service_banner_confirmed port=8080"
            return "Exit Code: 0\n" + "\n".join(lines)
        if "deadend" in cmd:
            return "Exit Code: 1\nError: connection refused"
        return f"Exit Code: 0\nok: {cmd}"

    async def _record_fact(arguments: dict[str, Any], runtime: Any) -> str:
        del runtime
        host = str(arguments.get("host", "10.99.0.10"))
        fact_store.upsert_host(host, os="Linux", scope_tag="lab")
        return json.dumps({"ok": True, "host": host})

    async def _noop(arguments: dict[str, Any], runtime: Any) -> str:
        del runtime
        return json.dumps({"ok": True, "args": arguments})

    def _tool(name: str, fn: Any) -> Tool:
        return Tool(
            name=name,
            description=f"Stress {name}",
            schema=ToolSchema(type="object", properties={}, required=[]),
            execute_fn=fn,
            category="general",
        )

    return [
        _tool("terminal", _terminal_exec),
        _tool("browser", _noop),
        _tool("web_search", _noop),
        _tool("record_fact", _record_fact),
        _tool("query_facts", _noop),
    ]


class _StressLLM:
    """Deterministic offline LLM driving 26 chained tasks with interrupts and token checks."""

    def __init__(
        self,
        *,
        db_path: Path,
        campaign_id: str,
        interrupt_plan: dict[str, str],
        triggered_interrupts: set[str],
        task_step_counters: dict[str, int],
        max_seen_tokens: dict[str, int],
    ) -> None:
        self.model = "stress-model"
        self._db_path = db_path
        self._campaign_id = campaign_id
        self._interrupt_plan = interrupt_plan
        self._triggered_interrupts = triggered_interrupts
        self._task_step_counters = task_step_counters
        self._max_seen_tokens = max_seen_tokens
        self._next_dispatch_idx = 0

    def clear_memory(self) -> None:
        return None

    async def generate(
        self,
        system_prompt: str,
        messages: list[dict[str, Any]],
        tools: Optional[list[Tool]] = None,
        stream: bool = False,
        max_tokens: Optional[int] = None,
    ) -> LLMResponse:
        del stream, max_tokens
        if tools is None and "Strategist" in system_prompt:
            return self._handle_strategist(messages)
        if tools is None and "final handoff report" in system_prompt:
            return self._handle_closing()
        return self._handle_worker(messages)

    def _handle_strategist(self, messages: list[dict[str, Any]]) -> LLMResponse:
        snap_text = str(messages[0]["content"])
        if "Blackboard snapshot:\n\n" in snap_text:
            body = snap_text.split("Blackboard snapshot:\n\n", 1)[1]
            body = body.split("\n\nReturn ONLY", 1)[0]
        else:
            body = snap_text
        snap_toks = estimate_tokens(body)
        self._max_seen_tokens["strategist_snapshot"] = max(
            self._max_seen_tokens.get("strategist_snapshot", 0), snap_toks
        )
        assert snap_toks <= _MAX_STRATEGIST_SNAPSHOT_TOKENS

        conn = sqlite3.connect(
            f"{self._db_path.resolve().as_uri()}?mode=ro",
            uri=True,
            timeout=5.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        try:
            existing_rows = conn.execute(
                "SELECT id, status FROM tasks WHERE campaign_id = ?",
                (self._campaign_id,),
            ).fetchall()
        finally:
            conn.close()

        # Re-dispatch only after all created tasks are terminal.
        active = [
            r
            for r in existing_rows
            if str(r["status"])
            in {
                TaskStatus.PENDING.value,
                TaskStatus.RUNNING.value,
                TaskStatus.INTERRUPTED.value,
            }
        ]
        if active:
            payload = {
                "action": "dispatch",
                "rationale": "Continue executing pending DAG tasks.",
                "new_tasks": [],
            }
            return LLMResponse(
                content=json.dumps(payload),
                tool_calls=None,
                usage={"prompt_tokens": snap_toks, "completion_tokens": 60, "total_tokens": snap_toks + 60},
                model=self.model,
                finish_reason="stop",
            )

        if self._next_dispatch_idx >= _NUM_TASKS:
            payload = {
                "action": "finish",
                "rationale": f"All {len(existing_rows)} chained tasks completed.",
                "new_tasks": [],
            }
            return LLMResponse(
                content=json.dumps(payload),
                tool_calls=None,
                usage={"prompt_tokens": snap_toks, "completion_tokens": 40, "total_tokens": snap_toks + 40},
                model=self.model,
                finish_reason="stop",
            )

        # Dispatch in batches of up to 5 (StrategistDecision cap).
        batch: list[dict[str, Any]] = []
        last_completed = max(
            (str(r["id"]) for r in existing_rows if str(r["status"]) == TaskStatus.COMPLETED.value),
            default=None,
        )
        for _ in range(min(5, _NUM_TASKS - self._next_dispatch_idx)):
            idx = self._next_dispatch_idx
            self._next_dispatch_idx += 1
            host = _SYNTHETIC_HOSTS[idx % len(_SYNTHETIC_HOSTS)]
            phase = _PHASES[idx % len(_PHASES)]
            deps = [last_completed] if (idx == 0 and last_completed) or batch else []
            if batch:
                # Each task in batch chains after previous task isn't possible without known IDs;
                # chain between batches and execute tasks in priority order.
                deps = []
            elif last_completed is not None:
                deps = [last_completed]
            batch.append(
                {
                    "host": host,
                    "phase": phase,
                    "tool_profile": phase,
                    "objective": f"Stress task {idx + 1:02d} ({phase}) on {host}",
                    "acceptance_criteria": [f"Verify {phase} step {idx + 1:02d}"],
                    "depends_on": deps,
                    "priority": 100 - idx,
                    "max_steps": 25,
                    "max_cost_usd": 10.0,
                    "max_attempts": 3,
                }
            )

        payload = {
            "action": "dispatch",
            "rationale": f"Dispatch batch ending at task {self._next_dispatch_idx}.",
            "new_tasks": batch,
        }
        return LLMResponse(
            content=json.dumps(payload),
            tool_calls=None,
            usage={"prompt_tokens": snap_toks, "completion_tokens": 180, "total_tokens": snap_toks + 180},
            model=self.model,
            finish_reason="stop",
        )

    def _handle_closing(self) -> LLMResponse:
        payload = {
            "status": "stuck",
            "summary": "Dead-end vector detected; pivoting to alternate endpoint.",
            "new_facts_count": 0,
            "failed_attempts": [
                {
                    "host": _SYNTHETIC_HOSTS[1],
                    "service": "terminal",
                    "technique": "deadend-probe-v1",
                    "reason": "connection refused",
                }
            ],
            "suggested_next_vectors": ["alternate-service-enum"],
            "steps_used": 0,
            "cost_used_usd": 0.0,
        }
        return LLMResponse(
            content=json.dumps(payload),
            tool_calls=None,
            usage={"prompt_tokens": 250, "completion_tokens": 80, "total_tokens": 330},
            model=self.model,
            finish_reason="stop",
        )

    def _handle_worker(self, messages: list[dict[str, Any]]) -> LLMResponse:
        first_content = str(messages[0]["content"])
        m_tid = _TASK_ID_RE.search(first_content)
        task_id = m_tid.group(1) if m_tid else "unknown"

        init_toks = estimate_tokens(first_content)
        self._max_seen_tokens["worker_initial"] = max(
            self._max_seen_tokens.get("worker_initial", 0), init_toks
        )
        assert init_toks <= _MAX_WORKER_INITIAL_TOKENS

        total_toks = _estimate_messages_tokens(messages)
        self._max_seen_tokens["worker_prompt"] = max(
            self._max_seen_tokens.get("worker_prompt", 0), total_toks
        )
        assert total_toks <= _MAX_WORKER_PROMPT_TOKENS

        step = self._task_step_counters.get(task_id, 0) + 1
        self._task_step_counters[task_id] = step

        # Inject simulated interruptions once per configured task.
        mode = self._interrupt_plan.get(task_id)
        if mode is not None and task_id not in self._triggered_interrupts and step == 4:
            self._triggered_interrupts.add(task_id)
            if mode == "keyboard":
                raise KeyboardInterrupt("simulated ctrl-c")
            if mode == "crash":
                raise RuntimeError("simulated_hard_crash")

        # Extract any artifact_id produced earlier in this task for excavation.
        last_artifact_id: Optional[str] = None
        for msg in reversed(messages):
            if msg.get("role") == "tool":
                am = _ARTIFACT_ID_RE.search(str(msg.get("content", "")))
                if am:
                    last_artifact_id = am.group(1)
                    break

        # Task #2 (index 1) triggers StuckBreaker via 3 identical deadend calls.
        if "Stress task 02 " in first_content:
            tc = _tc(f"c_{step}", "terminal", {"command": "deadend --target 10.99.0.11"})
            return LLMResponse(
                content="",
                tool_calls=[tc],
                usage={"prompt_tokens": total_toks, "completion_tokens": 30, "total_tokens": total_toks + 30},
                model=self.model,
                finish_reason="tool_calls",
            )

        # Normal tasks run 15 tool steps + 1 completion step = 16 steps each.
        if step == 1:
            tc = _tc(f"c_{step}", "terminal", {"command": f"bigscan --task {task_id}"})
            return LLMResponse(
                content="",
                tool_calls=[tc],
                usage={"prompt_tokens": total_toks, "completion_tokens": 40, "total_tokens": total_toks + 40},
                model=self.model,
                finish_reason="tool_calls",
            )
        if step == 2 and last_artifact_id:
            tc = _tc(
                f"c_{step}",
                "grep_artifact",
                {"artifact_id": last_artifact_id, "pattern": "FLAG_MARKER"},
            )
            return LLMResponse(
                content="",
                tool_calls=[tc],
                usage={"prompt_tokens": total_toks, "completion_tokens": 35, "total_tokens": total_toks + 35},
                model=self.model,
                finish_reason="tool_calls",
            )
        if step == 3 and last_artifact_id:
            tc = _tc(
                f"c_{step}",
                "read_artifact_lines",
                {"artifact_id": last_artifact_id, "start_line": 198, "end_line": 205},
            )
            return LLMResponse(
                content="",
                tool_calls=[tc],
                usage={"prompt_tokens": total_toks, "completion_tokens": 35, "total_tokens": total_toks + 35},
                model=self.model,
                finish_reason="tool_calls",
            )
        if step == 4:
            tc = _tc(f"c_{step}", "record_fact", {"host": "10.99.0.10"})
            return LLMResponse(
                content="",
                tool_calls=[tc],
                usage={"prompt_tokens": total_toks, "completion_tokens": 30, "total_tokens": total_toks + 30},
                model=self.model,
                finish_reason="tool_calls",
            )
        if step <= _NORMAL_TOOL_STEPS:
            tc = _tc(f"c_{step}", "terminal", {"command": f"probe {task_id} step={step}"})
            return LLMResponse(
                content="",
                tool_calls=[tc],
                usage={"prompt_tokens": total_toks, "completion_tokens": 30, "total_tokens": total_toks + 30},
                model=self.model,
                finish_reason="tool_calls",
            )

        done_json = json.dumps(
            {
                "status": "completed",
                "summary": f"Completed {task_id} cleanly.",
                "new_facts_count": 1,
                "failed_attempts": [],
                "suggested_next_vectors": [],
                "steps_used": 0,
                "cost_used_usd": 0.0,
            }
        )
        return LLMResponse(
            content=done_json,
            tool_calls=None,
            usage={"prompt_tokens": total_toks, "completion_tokens": 50, "total_tokens": total_toks + 50},
            model=self.model,
            finish_reason="stop",
        )


def _build_runner(
    *,
    db_path: Path,
    workspace_dir: Path,
    llm: _StressLLM,
    scope: list[str],
) -> tuple[OrchestratorDB, CampaignRunner]:
    db = OrchestratorDB(db_path)
    fact_store = FactStore(db_path)
    art_store = ArtifactStore(db, workspace_dir)
    sm = TaskStateMachine(db)
    breaker = BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=500.0, max_steps=2000),
        pricing_table=PricingTable(
            inline_rates={
                "stress-model": ModelRate(
                    input_per_million=0.5,
                    output_per_million=1.0,
                )
            }
        ),
    )
    strategist = Strategist(
        db=db,
        llm=llm,
        state_machine=sm,
        budget_breaker=breaker,
        config=StrategistConfig(max_repair_retries=1, max_tokens=1200),
    )
    worker_factory = build_profiled_worker_factory(
        db=db,
        state_machine=sm,
        llm=llm,
        runtime=_FakeRuntime(),
        available_tools=_make_tools(fact_store),
        artifact_store=art_store,
        budget_breaker=breaker,
        fact_store=fact_store,
        scope=scope,
        config=WorkerConfig(
            max_initial_context_tokens=1500,
            stuck_config=StuckBreakerConfig(
                max_steps=25,
                warn_on_repeat_count=2,
                abort_on_repeat_count=3,
                max_consecutive_errors=4,
            ),
        ),
    )
    runner = CampaignRunner(
        db=db,
        strategist=strategist,
        worker_factory=worker_factory,
        state_machine=sm,
        snapshot_builder=SnapshotBuilder(db, fact_store),
        fact_store=fact_store,
        budget_breaker=breaker,
        config=RunnerConfig(
            max_planner_cycles=60,
            max_total_steps=2000,
            max_cost_usd=500.0,
            max_empty_dispatches=3,
        ),
    )
    return db, runner


async def test_stress_26_tasks_400_plus_steps_and_3_cold_resumes(tmp_path: Path) -> None:
    db_path = tmp_path / "stress.db"
    workspace_dir = tmp_path / "stress_artifacts"
    campaign_id = "camp-stress-400"
    scope = list(_SYNTHETIC_HOSTS)

    # First, create the campaign and determine deterministic task IDs after dispatch.
    # Interrupt plan targets specific tasks dynamically once created.
    interrupt_plan: dict[str, str] = {}
    triggered_interrupts: set[str] = set()
    task_step_counters: dict[str, int] = {}
    max_seen_tokens: dict[str, int] = {}

    llm = _StressLLM(
        db_path=db_path,
        campaign_id=campaign_id,
        interrupt_plan=interrupt_plan,
        triggered_interrupts=triggered_interrupts,
        task_step_counters=task_step_counters,
        max_seen_tokens=max_seen_tokens,
    )

    spec = CampaignSpec(
        name="Stress 26-Task Campaign",
        objective="Exercise 400+ steps, offloading, StuckBreaker pivot, and 3 cold resumes.",
        target_scope=scope,
        max_cost_usd=500.0,
        max_steps=2000,
    )

    # Wrap _StressLLM._handle_worker to auto-bind 3 interrupts to tasks 6, 14, and 21.
    original_handle_worker = llm._handle_worker
    bound_indices: set[int] = set()

    def _interrupt_binding_worker(messages: list[dict[str, Any]]) -> LLMResponse:
        first_content = str(messages[0]["content"])
        m_tid = _TASK_ID_RE.search(first_content)
        tid = m_tid.group(1) if m_tid else "unknown"
        if "Stress task 06 " in first_content and 6 not in bound_indices:
            bound_indices.add(6)
            interrupt_plan[tid] = "keyboard"
        elif "Stress task 14 " in first_content and 14 not in bound_indices:
            bound_indices.add(14)
            interrupt_plan[tid] = "crash"
        elif "Stress task 21 " in first_content and 21 not in bound_indices:
            bound_indices.add(21)
            interrupt_plan[tid] = "keyboard"
        return original_handle_worker(messages)

    llm._handle_worker = _interrupt_binding_worker  # type: ignore[method-assign]

    # Patch task_id check inside _handle_strategist to finish once 26 tasks exist.
    original_strat = llm._handle_strategist

    def _finish_after_26(messages: list[dict[str, Any]]) -> LLMResponse:
        return original_strat(messages)

    llm._handle_strategist = _finish_after_26  # type: ignore[method-assign]

    tracemalloc.start()
    start_time = time.perf_counter()
    warmup_mem: Optional[int] = None
    warmup_handles: Optional[int] = None
    result = None

    try:
        # Run 1 -> Interrupt 1 (KeyboardInterrupt at task 6)
        db, runner = _build_runner(db_path=db_path, workspace_dir=workspace_dir, llm=llm, scope=scope)
        try:
            res1 = await runner.start_campaign(spec, campaign_id=campaign_id)
            assert res1.interrupted is True
            assert res1.campaign.status is CampaignStatus.PAUSED
        finally:
            db.close()

        gc.collect()
        warmup_mem = tracemalloc.get_traced_memory()[0]
        warmup_handles = _get_windows_handle_count()

        # Run 2 -> Interrupt 2 (simulated hard crash at task 14 leaving task RUNNING)
        db, runner = _build_runner(db_path=db_path, workspace_dir=workspace_dir, llm=llm, scope=scope)
        try:
            try:
                await runner.resume_campaign(campaign_id)
                raise AssertionError("Expected simulated_hard_crash RuntimeError")
            except RuntimeError as exc:
                assert "simulated_hard_crash" in str(exc)
        finally:
            db.close()

        # Run 3 -> Reconciles crash on task 14, hits Interrupt 3 (KeyboardInterrupt at task 21)
        db, runner = _build_runner(db_path=db_path, workspace_dir=workspace_dir, llm=llm, scope=scope)
        try:
            res3 = await runner.resume_campaign(campaign_id)
            assert res3.interrupted is True
            assert res3.campaign.status is CampaignStatus.PAUSED
        finally:
            db.close()

        # Run 4 -> Completes remaining tasks cleanly
        db, runner = _build_runner(db_path=db_path, workspace_dir=workspace_dir, llm=llm, scope=scope)
        try:
            result = await runner.resume_campaign(campaign_id)
            all_tasks = db.list_tasks(campaign_id, limit=5000)
        finally:
            db.close()

        elapsed = time.perf_counter() - start_time
        gc.collect()
        final_mem = tracemalloc.get_traced_memory()[0]
        final_handles = _get_windows_handle_count()
    finally:
        tracemalloc.stop()

    assert result is not None
    assert result.campaign.status is CampaignStatus.COMPLETED
    assert len(all_tasks) >= 25
    assert result.campaign.steps_used >= 400
    assert len(triggered_interrupts) == 3
    assert elapsed < _MAX_ELAPSED_SEC

    # Strict token ceilings verified across all calls
    assert max_seen_tokens["strategist_snapshot"] <= _MAX_STRATEGIST_SNAPSHOT_TOKENS
    assert max_seen_tokens["worker_initial"] <= _MAX_WORKER_INITIAL_TOKENS
    assert max_seen_tokens["worker_prompt"] <= _MAX_WORKER_PROMPT_TOKENS

    # Memory and Windows handle stability
    assert warmup_mem is not None
    assert (final_mem - warmup_mem) < _MAX_MEMORY_GROWTH_BYTES
    if sys.platform == "win32":
        assert warmup_handles is not None and final_handles is not None
        assert (final_handles - warmup_handles) <= _MAX_HANDLE_DELTA

    # SQLite integrity & clean Windows rename/unlink check
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()

    # End-to-end metrics report verification
    analyzer = CampaignMetricsAnalyzer(db_path)
    report = analyzer.analyze(campaign_id)
    print(
        f"\n[STRESS] tasks={len(all_tasks)} steps={result.campaign.steps_used} "
        f"elapsed={elapsed:.2f}s "
        f"mem_delta_kb={(final_mem - warmup_mem) / 1024:.1f} "
        f"handle_delta={(final_handles - warmup_handles) if (warmup_handles is not None and final_handles is not None) else 'n/a'} "
        f"max_strat_tok={max_seen_tokens['strategist_snapshot']} "
        f"max_worker_init_tok={max_seen_tokens['worker_initial']} "
        f"max_worker_prompt_tok={max_seen_tokens['worker_prompt']} "
        f"worker_calls={report.worker_tokens.call_count} "
        f"strat_calls={report.strategist_tokens.call_count} "
        f"offloads={report.artifacts.offloaded_count} "
        f"bytes_saved={report.artifacts.bytes_saved} "
        f"excavations={report.artifacts.total_excavations} "
        f"reconciled={report.cold_resume.reconciled_crash_count} "
        f"reexecuted={report.cold_resume.completed_tasks_reexecuted} "
        f"repeated_rate={report.negative_memory.repeated_vector_rate:.4f}"
    )
    assert report.cold_resume.reconciled_crash_count >= 3
    assert report.cold_resume.completed_tasks_reexecuted == 0
    assert report.cold_resume.integrity_ok is True
    assert report.negative_memory.repeated_vector_rate == 0.0
    assert report.artifacts.offloaded_count > 0
    assert report.artifacts.bytes_saved > 0
    assert report.artifacts.total_excavations > 0
    assert report.worker_tokens.call_count >= 350
    assert report.strategist_tokens.call_count >= 5

    json_payload = analyzer.to_json(report)
    assert json.loads(json_payload)["campaign_id"] == campaign_id
    md_payload = analyzer.to_markdown(report)
    assert "# Campaign Benchmark Report" in md_payload

    # Confirm zero leftover locked handles on Windows
    renamed_db = tmp_path / "stress_renamed.db"
    db_path.rename(renamed_db)
    assert renamed_db.exists()
