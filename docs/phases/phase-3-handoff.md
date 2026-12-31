# Phase 3 Handoff — StuckBreaker & EphemeralWorker

- **Branch:** `feat/orch-phase3-worker` (branched from `feat/orch-phase2-artifacts` commit `408f2e8`)
- **Date:** 2026-12-31
- **Environment:** Native Windows 10/11 (PowerShell 5.1, Python 3.12.10 in `.venv\Scripts\`, no WSL)
- **Scope:** Implemented deterministic loop/stagnation detection (`orchestrator/stuck_breaker.py`), isolated single-task execution (`orchestrator/worker.py`), package re-exports (`orchestrator/__init__.py`), TDD + Hypothesis test suites (`tests/orchestrator/test_stuck_breaker.py`, `tests/orchestrator/test_worker_handoff.py`), and this handoff document. **Zero files modified under `pentestagent/`**, and no Phase 4–5 modules (`snapshot.py`, `strategist.py`, `runner.py`, `profiles.py`, CLI/TUI) were created. No commit has been made yet.

## 1. Files Created / Modified

### Created — Package & Docs
- `orchestrator/stuck_breaker.py` — Deterministic call/error normalizers, configurable loop/error/stagnation breaker (`StuckBreaker`), and `StuckAction` / `StuckDecision`.
- `orchestrator/worker.py` — Isolated single-task execution worker (`EphemeralWorker`), token-budgeted initial context helpers, two-level fail-closed budget enforcement, active `ArtifactMiddleware` integration, cheap closing synthesis call, and deterministic fail-closed handoff fallback.
- `docs/phases/phase-3-handoff.md` — This handoff document.

### Created — Tests (`tests/orchestrator/`)
- `tests/orchestrator/test_stuck_breaker.py` — Unit and Hypothesis property tests (15 tests including 4 `@given` properties).
- `tests/orchestrator/test_worker_handoff.py` — End-to-end integration tests covering isolation, token cap, structured handoff, local/global budgets, retries, `StuckBreaker`, `ArtifactMiddleware`, fallback extraction, scope rejection, and secret redaction (16 tests).

### Modified
- `orchestrator/__init__.py` — Re-exports public Phase 3 symbols alongside Phase 1–2 exports.

## 2. Public API

### `orchestrator/stuck_breaker.py`
- `StuckAction(str, Enum)`: `CONTINUE`, `WARN`, `NUDGE_PIVOT`, `ABORT_STUCK`.
- `StuckBreakerConfig` (frozen dataclass, strict validation rejecting bools/invalid ranges):
  - `max_steps: int = 15`
  - `warn_on_repeat_count: int = 2`
  - `abort_on_repeat_count: int = 3`
  - `max_consecutive_errors: int = 4`
  - `pivot_step_ratio: float = 0.70`
  - `max_pivots: int = 1`
- `StuckDecision` (frozen dataclass): `action`, `reason`, `system_message`, `call_signature`, `error_signature`, `repeat_count`, `consecutive_errors`, `step_number`, `has_evidence_progress`.
- Pure normalizers:
  - `normalize_args(arguments: Any) -> Any` — Recursive dict key sorting, whitespace collapsing, POSIX/Windows temp-path normalization to `<TMP_PATH>`, hostile-type safe (`bytes`, `NaN`/`Inf`, `set`, `tuple`, arbitrary objects).
  - `normalize_call_signature(tool_name: str, arguments: Any) -> str` — 64-char lowercase hex SHA-256.
  - `normalize_error_signature(exit_code: int, error_text: Optional[str]) -> str` — ANSI/secret sanitization via `sanitize_output_text`, timestamp/PID/hex-addr/temp-path normalization, bounded to 512 chars, 64-char lowercase hex SHA-256.
- `StuckBreaker(config: Optional[StuckBreakerConfig] = None)`:
  - `record_step(*, tool_name, arguments, exit_code, error_text=None, tool_exception=False, new_facts_count=0, new_artifact_id=None, artifact_sha256=None, artifact_byte_size=None, step_number=None) -> StuckDecision`
  - `reset() -> None`, `snapshot() -> dict[str, Any]`
  - Read-only properties: `consecutive_errors`, `steps_recorded`, `pivots_issued`, `has_evidence_progress`.
- Rule priority:
  1. `repeat_count >= abort_on_repeat_count` → `ABORT_STUCK`
  2. `consecutive_errors >= max_consecutive_errors` → `ABORT_STUCK`
  3. `repeat_count >= warn_on_repeat_count` → `WARN` (with system directive)
  4. `not has_evidence_progress` and `pivots_issued < max_pivots` and `step >= ceil(round(max_steps * pivot_step_ratio, 9))` → `NUDGE_PIVOT` (max 1/task)
  5. `CONTINUE`
- Consecutive error reset: resets to `0` **only** on a successful step (`exit_code == 0 and not tool_exception`) with real evidence progress (`new_facts_count > 0` or new non-empty artifact with unseen `sha256`/`artifact_id`).

### `orchestrator/worker.py`
- `WorkerBudgetExceededError(BudgetExceededError)`: carries `task_id`, `campaign_id`, `worker_result: WorkerResult` (persisted as `INTERRUPTED`), and `task_record: TaskRecord` (persisted in `TaskStatus.INTERRUPTED`).
- `WorkerConfig` (frozen dataclass): `max_initial_context_tokens: int = 1500`, `tool_timeout_sec: int = 120`, `closing_max_tokens: int = 600`, `include_artifact_tools: bool = True`, `stuck_config: Optional[StuckBreakerConfig] = None`.
- Helpers: `count_tokens(text: str) -> int`, `truncate_to_token_budget(text: str, max_tokens: int) -> str` (lazy `tiktoken` `cl100k_base` with deterministic offline fallback).
- `EphemeralWorker`:
  - `__init__(*, db, state_machine, llm, runtime, tools, artifact_middleware=None, artifact_store=None, budget_breaker=None, fact_store=None, scope=None, config=None)`
  - `async def run(task: TaskRecord, *, initial_context: str = "", artifact_middleware: Optional[ArtifactMiddleware] = None) -> WorkerResult`

## 3. Confirmed Integration Decisions

- **Zero legacy risk:** `EphemeralWorker` runs a dedicated minimal loop inside `orchestrator/worker.py` reusing `LLM.generate`, `ToolExecutor`, `BudgetCircuitBreaker`, `FactStore`, and `ArtifactMiddleware`. No file under `pentestagent/` was modified.
- **Global budget circuit breaker (`budget.py`):** Checked fail-closed **before** every LLM call. Exhaustion triggers zero additional LLM calls (closing synthesis is skipped), persists `WorkerResult(status=INTERRUPTED)` + deterministic `failed_attempts` + `budget_exceeded` event, transitions task to `INTERRUPTED`, and raises `WorkerBudgetExceededError`. When resuming an `INTERRUPTED` task while global budget is still exhausted, no retry attempt is consumed.
- **No double counting in `budget.py`:** `EphemeralWorker` compares `breaker.snapshot().record_ids` before/after each `llm.generate(...)`. If the LLM already recorded the call into `BudgetCircuitBreaker`, the worker uses the snapshot delta; otherwise it calls `breaker.record_call(...)`.
- **Local task limits on retries:**
  - `task.max_steps` is enforced **per attempt** (`run_steps >= task.max_steps`).
  - `task.max_cost_usd` is enforced **cumulatively for the task** (`initial_task_cost + run_cost_usd >= task.max_cost_usd`).
- **Cheap closing synthesis call:** When forced to stop by `max_steps` or `StuckBreaker` and global budget still has margin, makes one `tools=None` call (`max_tokens=config.closing_max_tokens`). Its USD cost is added to `cost_used_usd`, while `steps_used` counts only main-loop turns (`count_step=False` when manually recorded). On exception, invalid JSON, schema violation, or exhausted global margin, a deterministic fallback extractor guarantees `WorkerResult` and `failed_attempts` persistence.
- **Campaign counters:** `EphemeralWorker` updates **only** `tasks` (via `TaskStateMachine.transition_task`) and `task_events`. Calling `OrchestratorDB.record_campaign_usage(...)` is reserved for Phase 4 (`runner.py`).
- **Artifact excavation:** Calls `active_middleware.process_output(...)` directly (avoiding double offloading and capturing `ArtifactRecord` metadata for `StuckBreaker` progress checks) and attaches isolated `create_artifact_tools(store, campaign_id=...)` without mutating the global tool registry.
- **Hallucinated artifact ID protection:** Any `evidence_artifact_id` emitted by the LLM is verified against `OrchestratorDB.get_artifact(id)` (campaign match) before inserting into `failed_attempts`, preventing FK violations.

## 4. Verification Results (Real Command Outputs)

| Command | Result |
| :--- | :--- |
| `.venv\Scripts\pytest.exe tests/orchestrator/ --tb=short` (RED phase) | `collected 235 items / 2 errors` (`ModuleNotFoundError: No module named 'orchestrator.stuck_breaker'`) — exit 1 as expected |
| `.venv\Scripts\pytest.exe tests/orchestrator/ -q --cov=orchestrator --cov-report=term-missing --cov-fail-under=95` | **266 passed in 80.95s**, total coverage **96.75%** (exit 0) |
| `.venv\Scripts\ruff.exe check orchestrator/ tests/orchestrator/` | **All checks passed!** — 0 errors (exit 0) |
| `.venv\Scripts\pyright.exe --pythonpath g:\Blackwall\.venv\Scripts\python.exe orchestrator/ tests/orchestrator/` | **0 errors, 0 warnings, 0 informations** (exit 0) |
| `.venv\Scripts\bandit.exe -r orchestrator/` | **No issues identified.** — 4341 LOC scanned, 0 Low/Medium/High, 0 `#nosec`, 0 skipped files (exit 0) |
| `.venv\Scripts\pytest.exe tests/unit/ tests/security/ --tb=short -q` | **1352 passed, 79 warnings in 58.31s** (exit 0; pre-existing `pytest.mark.timeout` and Python 3.14 tarfile warnings) |

### Coverage Breakdown (`orchestrator/`)
- `orchestrator/__init__.py`: **100%** (7 stmts, 0 miss)
- `orchestrator/contracts.py`: **100%** (281 stmts, 0 miss)
- `orchestrator/state_machine.py`: **100%** (209 stmts, 0 miss)
- `orchestrator/stuck_breaker.py`: **100%** (197 stmts, 0 miss)
- `orchestrator/worker.py`: **98%** (471 stmts, 9 miss — defensive `tiktoken` ImportError fallback, non-whitespace fallback, tiny clip, edge-case validation)
- `orchestrator/artifacts.py`: **95%** (485 stmts, 23 miss)
- `orchestrator/db.py`: **90%** (320 stmts, 32 miss)
- **TOTAL:** **96.75%** (1970 stmts, 64 miss)

### Manual Security & Invariant Audit
- Static scan across `orchestrator/*.py`: `assert=0`, `# nosec=0`, `except ...: pass=0`.
- `git diff --name-only`: only `orchestrator/__init__.py` modified (zero edits under `pentestagent/`).
- History isolation: `messages` is local to `EphemeralWorker.run()`, `llm.clear_memory()` is called on each run; verified across consecutive runs with distinct tasks.
- Global budget fail-closed: verified 0 LLM calls when pre-exhausted, 0 extra closing calls when exhausted mid-run or at close, and no attempt wasted when re-invoking an `INTERRUPTED` task with an exhausted breaker.
- No double counting: snapshot-delta detection verified against both self-recording LLMs and non-recording test doubles.
- Secret redaction: `sanitize_output_text(..., redact_secrets=True)` / `redact_secrets_in_text` applied before persisting `result_summary`, `failed_attempts`, and `task_events`.
- Guaranteed handoff: verified on tool exceptions, out-of-scope rejection, closing LLM exception, invalid JSON/schema, and missing global budget margin.

## 5. Entry Point for Phase 4 (`feat/orch-phase4-strategist`)

Phase 4 can branch directly from `feat/orch-phase3-worker` once committed:
1. **`orchestrator/snapshot.py`:** Build bounded blackboard snapshots from `FactStore` + `OrchestratorDB` (`tasks`, `failed_attempts`, `artifacts`) for Strategist planning.
2. **`orchestrator/strategist.py`:** Consume `StrategistDecision` (Phase 1 contract) to enqueue/cancel/reprioritize DAG tasks without exceeding campaign caps.
3. **`orchestrator/runner.py`:** Orchestrate the campaign loop calling `TaskStateMachine.get_next_runnable_task`, `EphemeralWorker.run(...)`, `OrchestratorDB.record_campaign_usage(...)` (reserved for Phase 4 to avoid double counting), and catching `WorkerBudgetExceededError` to transition the campaign to `CampaignStatus.BUDGET_EXCEEDED`.
