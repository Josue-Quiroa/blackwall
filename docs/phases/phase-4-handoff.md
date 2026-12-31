# Phase 4 Handoff — SnapshotBuilder, Strategist & CampaignRunner

- **Branch:** `feat/orch-phase4-strategist` (branched from `feat/orch-phase3-worker` commit `0b84fc6`)
- **Date:** 2026-12-31
- **Environment:** Native Windows 10/11 (PowerShell 5.1, Python 3.12.10 in `.venv\Scripts\`, no WSL)
- **Scope:** Implemented the orchestrator brain (`orchestrator/snapshot.py`, `orchestrator/strategist.py`, `orchestrator/runner.py`), public re-exports in `orchestrator/__init__.py`, TDD unit/contract/E2E suites (`tests/orchestrator/test_snapshot.py`, `tests/orchestrator/test_strategist_contracts.py`, `tests/orchestrator/test_e2e_mocked.py`), and this handoff document. **Zero files modified under `pentestagent/`**, zero modifications to Phase 1–3 modules (`contracts.py`, `db.py`, `state_machine.py`, `artifacts.py`, `stuck_breaker.py`, `worker.py`), and zero Phase 5 code (`profiles.py`, CLI/TUI). No commit has been made yet.

## 1. Files Created / Modified

### Created — Package & Docs
- `orchestrator/snapshot.py` — Pure-Python, 100% offline, deterministic, token-bounded blackboard snapshot builder (`SnapshotBuilder`, `estimate_tokens`, `truncate_text_to_tokens`).
- `orchestrator/strategist.py` — Tool-less JSON Strategist planner with bounded self-repair (up to 2 retries = 3 attempts), global budget checks, ownership enforcement, and atomic DAG persistence (`Strategist`).
- `orchestrator/runner.py` — Cold-resumable, fail-closed master campaign loop with deadlock guard, cycle/step/cost brakes, and graceful `KeyboardInterrupt` pause + WAL checkpoint (`CampaignRunner`).
- `docs/phases/phase-4-handoff.md` — This handoff document.

### Created — Tests (`tests/orchestrator/`)
- `tests/orchestrator/test_snapshot.py` — Offline/monotonic estimator, byte-for-byte determinism, hard caps with 500 facts / 200 failures / 80 tasks, host prioritization, secret redaction, negative-memory grouping/dedup, and edge cases (9 tests).
- `tests/orchestrator/test_strategist_contracts.py` — `tools=None` & memory clearing, atomic dispatch/cancel/reprioritize, self-repair on attempts 2 & 3, fail-closed schema errors, cycle/orphan/cross-campaign/cancelled-dep rollbacks, ownership/terminal validation, budget enforcement, anti-double-counting, and edge cases (9 tests).
- `tests/orchestrator/test_e2e_mocked.py` — Deterministic `ScriptedLLMProvider`, all 5 mandatory E2E scenarios, deadlock/abort/`max_planner_cycles` guards, and runner configuration/error-path coverage (7 tests).

### Modified
- `orchestrator/__init__.py` — Re-exports public Phase 4 symbols alongside Phase 1–3 exports.

## 2. Public API

### `orchestrator/snapshot.py`
- `estimate_tokens(text: str) -> int` — 100% pure Python (zero `tiktoken`, zero network), deterministic, monotonic on string prefixes.
- `truncate_text_to_tokens(text: str, max_tokens: int, *, marker: str = "...") -> str` — Binary-search prefix truncation guaranteeing `estimate_tokens(result) <= max_tokens`.
- `SnapshotQuotas` (frozen dataclass): `max_total_tokens`, `objective_budget_tokens`, `facts_tokens`, `tasks_tokens`, `failed_attempts_tokens`.
- Presets:
  - `STRATEGIST_QUOTAS`: total `2,500` (`200` objective/budget, `1,200` facts, `600` tasks, `500` negative memory).
  - `WORKER_QUOTAS`: total `1,500` (`150` objective/budget, `700` facts, `300` tasks, `350` negative memory).
  - Separator overhead (`\n\n` × 3) is reserved upfront so assembled snapshots stay strictly within `max_total_tokens`.
- `SnapshotSectionStats(name, tokens, max_tokens, included, total, omitted)`
- `SnapshotResult(text, total_tokens, max_tokens, sections, mode, campaign_id, task_id=None)`
- `SnapshotBuilder(db, fact_store=None, *, strategist_quotas=None, worker_quotas=None)`:
  - `build_strategist_snapshot(campaign_id, *, planner_cycle=None, max_planner_cycles=None) -> SnapshotResult`
  - `build_worker_context(campaign_id, task) -> SnapshotResult` (prioritizes `task.host` facts/failures; formats related tasks using `result_summary` only so unrelated task objectives never leak into worker prompts).
- All free text is redacted via `pentestagent.store.sqlite_store.redact_secrets_in_text`.
- Omitted record footers (`... [omitted N of M facts|tasks|failed_attempts]`) use `FactStore.get_summary()` so counts remain accurate even beyond `FactStore`'s 500-row query clamp.

### `orchestrator/strategist.py`
- Exceptions: `StrategistError`, `StrategistSchemaError` (`attempts`, `errors`, `last_raw_response`, `cost_used_usd`, `llm_calls`), `StrategistOwnershipError`, `StrategistBudgetExceededError(BudgetExceededError)` (`cost_used_usd`, `llm_calls`).
- `StrategistConfig(max_repair_retries=2, max_tokens=1200)`
- `StrategistOutcome(decision, created_tasks, cancelled_task_ids, reprioritized_tasks, attempts_used, cost_used_usd, llm_calls)`
- `Strategist(*, db, llm, state_machine=None, budget_breaker=None, config=None)`:
  - `async def decide(campaign_id, snapshot_text) -> tuple[StrategistDecision, int, float, int]` — Clears LLM memory, always passes `tools=None`, checks `BudgetCircuitBreaker` before every call (including repair retries), uses snapshot-delta anti-double-counting (`count_step=True, source="strategist"`), retries up to `max_repair_retries` with exact validation error, and fails closed with `StrategistSchemaError`.
  - `def apply_decision(campaign_id, decision, *, new_task_ids=None) -> tuple[list[TaskRecord], list[str], list[TaskRecord]]` — Single atomic `BEGIN IMMEDIATE` transaction validating campaign existence, ownership & transition legality for `cancel_task_ids` / `reprioritize`, non-cancelled/non-orphan/same-campaign dependencies, and full DAG acyclicity via `validate_dag` before performing any write.
  - `async def plan_and_apply(campaign_id, snapshot_text, *, new_task_ids=None) -> StrategistOutcome`

### `orchestrator/runner.py`
- `RunnerConfig(max_planner_cycles=20, max_total_steps=None, max_cost_usd=None, max_empty_dispatches=2, replan_after_every_task=False, close_db_on_interrupt=False, reraise_interrupt=False)`
- `CampaignRunResult(campaign, planner_cycles, tasks_executed, stop_reason, interrupted=False)`
- `CampaignRunner(*, db, strategist, worker=None, worker_factory=None, state_machine=None, snapshot_builder=None, fact_store=None, budget_breaker=None, config=None)`:
  - `async def start_campaign(spec, *, campaign_id=None) -> CampaignRunResult`
  - `async def resume_campaign(campaign_id) -> CampaignRunResult`
- Schema v1 compatibility: `task_events.task_id` remains `NOT NULL REFERENCES tasks(id)` with **zero changes** to `orchestrator/db.py`. Campaign-level events attach to the affected/anchor task when one exists; when 0 tasks exist, events are logged and reported in `CampaignRunResult.stop_reason`.
- `KeyboardInterrupt`: reconciles active `running` tasks (`running -> interrupted`), marks campaign `PAUSED`, records `campaign_paused` event when an anchor task exists, performs `PRAGMA wal_checkpoint(PASSIVE)` (or `db.close()` when `close_db_on_interrupt=True`), and returns `CampaignRunResult(..., interrupted=True)` (or re-raises if `reraise_interrupt=True`).
- Deadlock protection: stops cleanly as `CampaignStatus.FAILED` (`deadlock_no_runnable_tasks`) after `max_empty_dispatches` consecutive `dispatch` decisions leaving no runnable task.

## 3. Verified E2E Scenarios (`tests/orchestrator/test_e2e_mocked.py`)

| Scenario | Verified Behavior |
| :--- | :--- |
| 1. Happy path multi-phase (`recon` → `web` → `exploit` → `privesc` → `finish`) | Real `FactStore` writes persisted; 4 workers started with isolated histories (no cross-task marker leakage); Strategist received `tools=None` and snapshots `<= 2,500` tokens; exact campaign usage totals (`13` steps, `$1.30`). |
| 2. Pivot on negative memory | Worker A repeats failing command 3× → `StuckBreaker` aborts (`STUCK`) → `failed_attempts` persisted → Strategist snapshot includes `Negative Memory` → dispatches Worker B on alternate vector → `COMPLETED`. |
| 3. Crash & cold restart | Tasks 1 & 2 complete; `KeyboardInterrupt` mid-Task 3 pauses campaign cleanly (`PAUSED`, `PRAGMA integrity_check == ok`). Also simulates hard crash leaving Task 3 in `running` directly in SQLite; new `CampaignRunner` on same DB reconciles (`reconciled_crash`), finishes Task 3, and completes without repeating Tasks 1 & 2 (`attempts == 1`). |
| 4. Global budget brake | Cap exhausted mid-Task 2 → `WorkerBudgetExceededError` caught → campaign `BUDGET_EXCEEDED`, Task 2 `INTERRUPTED`, exact partial cost recorded (`$0.30`), **0** additional LLM calls (including on subsequent `resume_campaign`). |
| 5. Broken Strategist JSON | (5a) Malformed JSON on attempt 1 auto-repaired on attempt 2 → campaign `COMPLETED`. (5b) 3 consecutive broken JSONs → `StrategistSchemaError` → campaign `FAILED` with `0` tasks and `0` task events created, while failed LLM call usage (`3` steps, `$0.15`) is still recorded. |

## 4. Verification Results (Real Command Outputs)

| Command | Result |
| :--- | :--- |
| `.venv\Scripts\pytest.exe tests/orchestrator/ --tb=short` (RED phase) | `collected 266 items / 3 errors` (`ModuleNotFoundError` / `ImportError` for Phase 4 modules only) — exit 1 as expected |
| `.venv\Scripts\pytest.exe tests/orchestrator/ -v --cov=orchestrator --cov-report=term-missing --cov-fail-under=95` | **291 passed in 146.53s (0 warnings)**, total coverage **97.10%** (exit 0) |
| `.venv\Scripts\ruff.exe check orchestrator/ tests/orchestrator/` | **All checks passed!** — 0 errors (exit 0) |
| `.venv\Scripts\pyright.exe --pythonpath g:\Blackwall\.venv\Scripts\python.exe orchestrator/ tests/orchestrator/` | **0 errors, 0 warnings, 0 informations** (exit 0) |
| `.venv\Scripts\bandit.exe -r orchestrator/` | **No issues identified.** — 6018 LOC scanned, 0 Low/Medium/High, 0 `#nosec`, 0 skipped files (exit 0) |
| `.venv\Scripts\pytest.exe tests/unit/ tests/security/ --tb=short -q` | **1352 passed, 79 warnings in 48.09s** (exit 0; warnings are pre-existing `pytest.mark.timeout` and Python 3.14 tarfile deprecations) |

### Coverage Breakdown (`orchestrator/`)
- `orchestrator/__init__.py`: **100%** (10 stmts, 0 miss)
- `orchestrator/contracts.py`: **100%** (281 stmts, 0 miss)
- `orchestrator/state_machine.py`: **100%** (209 stmts, 0 miss)
- `orchestrator/stuck_breaker.py`: **100%** (197 stmts, 0 miss)
- `orchestrator/strategist.py`: **99%** (229 stmts, 2 miss)
- `orchestrator/runner.py`: **98%** (203 stmts, 5 miss)
- `orchestrator/worker.py`: **98%** (471 stmts, 9 miss)
- `orchestrator/snapshot.py`: **97%** (349 stmts, 9 miss)
- `orchestrator/artifacts.py`: **95%** (485 stmts, 23 miss)
- `orchestrator/db.py`: **90%** (320 stmts, 32 miss)
- **TOTAL:** **97.10%** (2754 stmts, 80 miss)

### Manual Security & Invariant Audit (`orchestrator/*.py`)
- AST check: `ast_except_pass: 0`, `ast_assert: 0`.
- Regex check: `# nosec: 0`.
- AST imports of `orchestrator/snapshot.py`: `['__future__', 'collections', 'collections.abc', 'contracts', 'dataclasses', 'db', 'pentestagent.store.sqlite_store', 're', 'state_machine', 'typing']` (zero `tiktoken`, zero network modules).
- `git diff --name-only`: only `orchestrator/__init__.py` modified among tracked files (zero edits under `pentestagent/` or Phase 1–3 modules).
- Atomic transactions: `Strategist.apply_decision` runs inside a single `BEGIN IMMEDIATE` transaction via `OrchestratorDB.transaction()`; any ownership, state, dependency, or DAG cycle error rolls back cleanly.
- Deadlock safety: `CampaignRunner` enforces `max_empty_dispatches`, `max_planner_cycles`, `max_total_steps`, and `max_cost_usd` before and after planning.

## 5. Entry Point for Phase 5 (`feat/orch-phase5-profiles-ui`)

Once `feat/orch-phase4-strategist` is committed, Phase 5 can branch directly from it:
1. **`orchestrator/profiles.py`:** Map `task.tool_profile` strings (e.g., `recon_default`, `web_default`, `ad_default`, `exploit_default`, `verify_default`) to filtered sets of Blackwall `Tool` instances.
2. **CLI / TUI integration:** Wire `CampaignRunner` (using `worker_factory=lambda task: EphemeralWorker(..., tools=resolve_profile(task.tool_profile))`) into explicit start/resume/status commands without altering legacy single-agent modes.
