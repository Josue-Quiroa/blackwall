# Phase 1 Handoff — Orchestrator State, Strict Contracts & State Machine

- **Branch:** `feat/orch-phase1-state`
- **Date:** 2026-12-30
- **Environment:** Native Windows 10/11 (PowerShell 5.1, Python 3.12.10 in `.venv\Scripts\`, no WSL)
- **Scope:** Isolated `orchestrator/` package implementing the Blackboard SQLite WAL persistence layer, strict Pydantic v2 contracts, and iterative DAG + task state machine. No Phase 2–5 modules (`artifacts.py`, `stuck_breaker.py`, `worker.py`, `strategist.py`, CLI/TUI) were implemented, and `.github/workflows/tests.yml` was not modified.

## 1. Files Created / Modified

### Modified
- `pyproject.toml`:
  - Added `"hypothesis>=6.100.0"` and `"bandit>=1.7.0"` to `[project.optional-dependencies].dev`.
  - Added `"orchestrator"` to `[tool.hatch.build.targets.wheel].packages` and `"orchestrator/**"` to `[tool.hatch.build.targets.sdist].include`.
  - Added `"orchestrator"` to `[tool.isort].known_first_party`.

### Created — Package (`orchestrator/`)
- `orchestrator/__init__.py` — Re-exports public contracts, `OrchestratorDB`, `TaskStateMachine`, transition constants, helpers, and exceptions.
- `orchestrator/contracts.py`:
  - Enums (`(str, Enum)`): `CampaignStatus`, `TaskPhase`, `TaskStatus`, `StrategistAction`, `WorkerStatus`.
  - Strict immutable base model `OrchestratorModel` (`extra="forbid"`, `strict=True`, `frozen=True`, `allow_inf_nan=False`).
  - Models: `CampaignSpec`, `CampaignRecord`, `TaskCreateSpec` (`acceptance_criteria: list[str]` non-empty), `TaskRecord`, `StrategistDecision` (`new_tasks` max 5, action consistency & cancel/reprioritize disjointness), `FailedAttemptRecord`, `ArtifactRecord` (64-char lowercase hex SHA-256 on `command_hash` & `sha256`, no `\x00` in `file_path`), `WorkerResult` (`status: WorkerStatus`, `summary` max 800 chars, `suggested_next_vectors` max 10), `TaskEventRecord`.
- `orchestrator/db.py`:
  - `SCHEMA_VERSION = 1`, `DEFAULT_BUSY_TIMEOUT_MS = 5000`.
  - `OrchestratorDB` with context manager (`__enter__`/`__exit__`), explicit `close()` (runs `PRAGMA wal_checkpoint(TRUNCATE)` and marks repository closed), `_connect()` (`isolation_level=None`, `PRAGMA busy_timeout=5000`, `PRAGMA journal_mode=WAL` with lock retry, `PRAGMA foreign_keys=ON`, `PRAGMA synchronous=NORMAL`, guaranteed `finally: conn.close()`), and `transaction()` (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`).
  - Tables: `orchestrator_schema_migrations`, `campaigns`, `tasks`, `artifacts`, `failed_attempts`, `task_events`.
  - Indexes: `idx_tasks_campaign_status_prio`, `idx_failed_attempts_campaign_host`, `idx_artifacts_campaign_task`, `idx_task_events_task_id`.
  - CRUD API (all accepting optional `conn` for atomic composition where applicable):
    - Campaigns: `create_campaign`, `get_campaign`, `list_campaigns`, `update_campaign_status`, `record_campaign_usage`, `delete_campaign`.
    - Tasks: `insert_task`, `get_task`, `list_tasks`, `get_task_campaigns_by_ids`, `update_task_priority`, `update_task_state`.
    - Artifacts: `record_artifact`, `get_artifact`, `list_artifacts`.
    - Failed attempts: `record_failed_attempt`, `list_failed_attempts`.
    - Audit events: `append_task_event`, `list_task_events`.
- `orchestrator/state_machine.py`:
  - Exceptions: `OrchestratorStateError`, `CampaignNotFoundError`, `TaskNotFoundError`, `InvalidTransitionError`, `DependencyCycleError`, `OrphanDependencyError`.
  - Constants/helpers: `TERMINAL_STATUSES` (`completed`, `exhausted`, `cancelled`), `VALID_TRANSITIONS`, `is_valid_transition(from_status, to_status)`, `validate_dag(graph)` (iterative 3-color DFS with explicit stack; zero recursion).
  - `TaskStateMachine(db)`:
    - `create_tasks(campaign_id, specs, *, task_ids=None)` / `create_task(...)` — atomic single-transaction validation of campaign existence, self-loops, orphan/cross-campaign deps, full campaign DAG, inserts, and `"created"` audit events.
    - `transition_task(task_id, to_status, *, ...)` — enforces transition matrix, increments `attempts` on entering `running`, rejects `running`/`pending` when `attempts >= max_attempts`, auto-transitions `failed`/`stuck` → `exhausted` with `event_type="auto_exhausted"` when `attempts >= max_attempts`.
    - `reconcile_interrupted_tasks(campaign_id, *, reason="cold_restart_recovery")` — idempotently moves `running` tasks to `interrupted` (`attempts < max_attempts`) or `exhausted` (`attempts >= max_attempts`) with audit events.
    - `get_next_runnable_task(campaign_id)` — deterministically picks `pending` or `interrupted` tasks (`attempts < max_attempts`) whose `depends_on` are 100% `completed`, ordered by `priority DESC, created_at ASC, id ASC`.

### Created — Tests (`tests/orchestrator/`)
- `tests/orchestrator/__init__.py`
- `tests/orchestrator/conftest.py`
- `tests/orchestrator/test_contracts.py`
- `tests/orchestrator/test_db_state.py`
- `tests/orchestrator/test_state_machine.py`
- `tests/orchestrator/test_properties.py` (Hypothesis `@settings(max_examples=50, deadline=None)`)

## 2. Key Technical Decisions & `FactStore` Compatibility

- **Non-destructive coexistence with `FactStore`:** `pentestagent/store/sqlite_store.py` uses `schema_meta(key='schema_version', value='1')`. `OrchestratorDB` tracks its own migrations in `orchestrator_schema_migrations` and never touches `schema_meta`, `hosts`, `services`, `credentials`, or `findings`. Tested in both initialization orders (`FactStore` → `OrchestratorDB` and `OrchestratorDB` → `FactStore`).
- **Fail-closed contracts:** `ConfigDict(extra="forbid", strict=True, frozen=True, allow_inf_nan=False)` plus custom exact-match `BeforeValidator` helpers for enums prevent silent coercion (`bool`→`int`/`float`, numeric strings, case mismatches, `NaN`/`Inf`). `WorkerResult.status` is restricted to `WorkerStatus` (`completed`, `failed`, `stuck`, `interrupted`).
- **Retry semantics:** `attempts` increments upon entering `running`. `get_next_runnable_task()` selects only `pending` or `interrupted` tasks with `attempts < max_attempts`. Tasks in `failed` or `stuck` require an explicit transition back to `pending` (e.g., by the Strategist) before being re-scheduled.
- **SQL injection hardening:** 100% static parameterized SQL literals using `(? IS NULL OR col = ?)` for optional filters. Zero dynamic SQL interpolation, zero `# nosec` comments, zero `assert` statements.
- **Windows file-handle safety:** Connections are opened per operation and closed in `finally: conn.close()`. `OrchestratorDB.close()` performs `PRAGMA wal_checkpoint(TRUNCATE)` so `.db`, `-wal`, and `-shm` files can be unlinked immediately on Windows during `pytest` `tmp_path` teardown.
- **Non-recursive DAG check:** `validate_dag()` uses an explicit stack (3-color iterative DFS) verified against 1,500-node chains with and without back-edges.

## 3. Verification Commands & Real Results

| Command | Result |
| :--- | :--- |
| `.venv\Scripts\python.exe -m pip install hypothesis bandit` | Installed `hypothesis-6.179.0`, `bandit-1.9.4` (exit 0) |
| `.venv\Scripts\pytest.exe tests/orchestrator/ --tb=short` (RED phase) | Failed as expected: `ModuleNotFoundError: No module named 'orchestrator'` (exit 1) |
| `.venv\Scripts\pytest.exe tests/orchestrator/ --cov=orchestrator --cov-report=term-missing --cov-fail-under=95 -q` | **185 passed in 43.14s**, total coverage **96.07%** (exit 0) |
| `.venv\Scripts\ruff.exe check orchestrator/ tests/orchestrator/` | **All checks passed!** — 0 errors (exit 0) |
| `.venv\Scripts\pyright.exe --pythonpath g:\Blackwall\.venv\Scripts\python.exe orchestrator/ tests/orchestrator/` | **0 errors, 0 warnings, 0 informations** (exit 0) |
| `.venv\Scripts\bandit.exe -r orchestrator/` | **No issues identified** — 0 Low / 0 Medium / 0 High, 0 `#nosec`, 1841 LOC scanned (exit 0) |
| `.venv\Scripts\pytest.exe tests/unit/ tests/security/ --tb=short -q` | **1352 passed, 79 warnings in 56.44s** (exit 0; warnings are pre-existing `pytest.mark.timeout` and Python 3.14 tarfile deprecations) |

### Coverage Breakdown (`orchestrator/`)
- `orchestrator/__init__.py`: **100%** (4 stmts, 0 miss)
- `orchestrator/contracts.py`: **100%** (281 stmts, 0 miss)
- `orchestrator/state_machine.py`: **100%** (209 stmts, 0 miss)
- `orchestrator/db.py`: **90%** (320 stmts, 32 miss — SQLite transient lock/busy retry paths and rollback error handler)
- **TOTAL:** **96.07%** (814 stmts, 32 miss)

### Manual Static Audit (`orchestrator/*.py`)
- `except ...: pass`: **0 found**
- `# nosec`: **0 found**
- `assert`: **0 found**
- `sqlite3.connect`: 2 call sites (`db.py:331`, `db.py:350`), both paired with `finally: conn.close()` (`db.py:339`, `db.py:378`).
- `validate_dag`: iterative DFS only (no recursive self-calls).

## 4. Entry Point for Phase 2 (`feat/orch-phase2-artifacts`)

Phase 2 can build directly on the stable Phase 1 API without modifying Phase 1 schemas or contracts:
1. **`orchestrator/artifacts.py` (artifact disk middleware):**
   - Write raw tool stdout/stderr safely under the workspace artifact directory with secret redaction (`pentestagent.store.sqlite_store.redact_secrets_in_text`), compute SHA-256 of command & output, byte size, and line count.
   - Persist metadata via `OrchestratorDB.record_artifact(ArtifactRecord(...))`.
   - Return bounded preview + artifact ID so ephemeral workers never blow context windows.
2. **`orchestrator/stuck_breaker.py` (progress / loop detector):**
   - Track repeated command hashes, exit codes, and zero-progress windows per task.
   - When triggered, invoke `TaskStateMachine.transition_task(task_id, TaskStatus.STUCK, reason=..., last_error=...)` (which automatically promotes to `TaskStatus.EXHAUSTED` when `attempts >= max_attempts`) and optionally persist negative knowledge via `OrchestratorDB.record_failed_attempt(...)`.
