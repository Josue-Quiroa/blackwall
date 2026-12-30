# Phase 2 Handoff — Artifact Middleware & Safe Excavation Tools

- **Branch:** `feat/orch-phase2-artifacts` (fast-forwarded from `feat/orch-phase1-state` commit `fd23878` before implementation)
- **Date:** 2026-12-30
- **Environment:** Native Windows 10/11 (PowerShell 5.1, Python 3.12.10 in `.venv\Scripts\`, no WSL)
- **Scope:** Implemented `orchestrator/artifacts.py`, opt-in executor/agent hooks, `EXEMPT_LOCAL_TOOLS` entries, TDD + Hypothesis test suites, and this handoff document. No Phase 3–5 modules (`stuck_breaker.py`, `worker.py`, `snapshot.py`, `strategist.py`, `profiles.py`, TUI) were created, and `pentestagent/tools/terminal/__init__.py` was left untouched. No commit has been made yet.

## 1. Files Created / Modified

### Created — Package & Docs
- `orchestrator/artifacts.py` — Artifact offloading middleware, atomic Windows-safe persistence, path-confined excavation tools, and isolated Blackwall `Tool` factory.
- `docs/phases/phase-2-handoff.md` — This handoff document.

### Created — Tests (`tests/orchestrator/`)
- `tests/orchestrator/test_artifacts.py` — Unit, security, confinement, hostile-input (including > 2 MB single line), edge-case, and Blackwall integration tests (46 tests).
- `tests/orchestrator/test_artifacts_properties.py` — Hypothesis fuzzing suite for hostile bytes/Unicode/ANSI/1 MB+ lines, Windows filename sanitization & confinement, arbitrary grep patterns, and arbitrary read line ranges (4 property tests).

### Modified
- `orchestrator/__init__.py` — Re-exports public Phase 2 symbols alongside Phase 1 exports.
- `pentestagent/tools/executor.py` — Added optional `output_middleware: Optional[Any] = None` to `ToolExecutor.__init__`; invokes `intercept_tool_output(...)` only when configured.
- `pentestagent/agents/base_agent.py` — Added optional `output_middleware: Optional[Any] = None` to `BaseAgent.__init__`; invokes `getattr(self, "output_middleware", None)` in `_execute_single(...)` so legacy dummy subclasses constructed without `__init__` remain 100% compatible.
- `pentestagent/workspaces/validation.py` — Added `"grep_artifact"` and `"read_artifact_lines"` to `EXEMPT_LOCAL_TOOLS`.

## 2. Public API of `orchestrator/artifacts.py`

Re-exported from `orchestrator`:
- `ArtifactPolicy` (frozen dataclass):
  - `max_inline_chars: int = 3500`
  - `max_inline_lines: int = 80`
  - `head_lines: int = 25`
  - `tail_lines: int = 35`
  - `preview_max_line_chars: int = 240`
  - `max_preview_chars: int = 3500`
  - `grep_max_matches_default: int = 40`, `grep_max_matches_cap: int = 100`
  - `grep_max_pattern_chars: int = 256`, `grep_max_line_chars: int = 300`, `grep_max_response_chars: int = 8000`, `grep_timeout_sec: float = 2.0`
  - `read_max_lines: int = 120`, `read_max_line_chars: int = 500`, `read_max_response_chars: int = 12000`
  - `persist_below_threshold: bool = False` (configurable to `True` for forensic archival)
  - `redact_secrets: bool = True` (uses `pentestagent.store.sqlite_store.redact_secrets_in_text` before persisting and computing `sha256`/`byte_size`/`line_count`)
  - `exempt_tools: frozenset[str] = frozenset({"grep_artifact", "read_artifact_lines"})` (prevents recursive offload)
- `ArtifactProcessResult` (frozen dataclass with `to_dict() -> dict[str, Any]`):
  - `text`, `offloaded`, `artifact`, `byte_size`, `line_count`, `was_truncated`
- `WINDOWS_RESERVED_NAMES`: `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`
- Pure helpers:
  - `sanitize_filename_segment(value: str, *, fallback: str = "tool", max_length: int = 64) -> str`
  - `sanitize_output_text(raw: str | bytes | bytearray | None, *, redact_secrets: bool = True) -> str`
  - `compute_command_hash(tool_name: str, arguments: Any) -> str`
  - `extract_exit_code(output: str, *, success: bool = True, explicit_exit_code: Optional[int] = None) -> int`
- `ArtifactStore(db: OrchestratorDB, workspace_dir: Path | str, *, policy: Optional[ArtifactPolicy] = None)`:
  - `campaign_artifacts_dir(campaign_id: str) -> Path`
  - `save_artifact(*, campaign_id, task_id, step_number, tool_name, command_hash, exit_code, raw_output, sanitized_text=None) -> tuple[ArtifactRecord, str]`
  - `build_preview(*, artifact: ArtifactRecord, text: str) -> str`
  - `grep_artifact(artifact_id: str, pattern: str, max_matches: int = 40, fixed_string: bool = False, *, expected_campaign_id: Optional[str] = None) -> dict[str, Any]`
  - `read_artifact_lines(artifact_id: str, start_line: int, end_line: int, *, expected_campaign_id: Optional[str] = None) -> dict[str, Any]`
- `ArtifactMiddleware(store: ArtifactStore, *, campaign_id: str, task_id: str, initial_step: int = 1)`:
  - `process_output(*, tool_name, arguments, output, exit_code=None, success=True, step_number=None) -> ArtifactProcessResult`
  - `intercept_tool_output(*, tool_name, arguments, output, success=True, exit_code=None) -> str`
- Convenience wrappers:
  - `grep_artifact(store: ArtifactStore, artifact_id: str, pattern: str, max_matches: int = 40, fixed_string: bool = False, *, expected_campaign_id: Optional[str] = None) -> dict[str, Any]`
  - `read_artifact_lines(store: ArtifactStore, artifact_id: str, start_line: int, end_line: int, *, expected_campaign_id: Optional[str] = None) -> dict[str, Any]`
- Isolated Blackwall tool factory:
  - `create_artifact_tools(store: ArtifactStore, *, campaign_id: Optional[str] = None) -> list[Tool]` (returns isolated `grep_artifact` and `read_artifact_lines` `Tool` instances without modifying the global `_tools` registry)

## 3. Integration Guide for Phase 3 (`EphemeralWorker`)

```python
from orchestrator import (
    ArtifactMiddleware,
    ArtifactStore,
    OrchestratorDB,
    create_artifact_tools,
)
from pentestagent.agents.pa_agent import PentestAgentAgent
from pentestagent.tools.executor import ToolExecutor

store = ArtifactStore(orch_db, workspace_dir)
middleware = ArtifactMiddleware(
    store,
    campaign_id=campaign_id,
    task_id=task.id,
)
artifact_tools = create_artifact_tools(store, campaign_id=campaign_id)

# Option A: BaseAgent / PentestAgentAgent worker loop
worker_agent = PentestAgentAgent(
    llm=llm,
    tools=[*profile_tools, *artifact_tools],
    runtime=runtime,
    target=task.host,
    scope=campaign_scope,
    output_middleware=middleware,
)

# Option B: Direct ToolExecutor
executor = ToolExecutor(
    runtime=runtime,
    scope=campaign_scope,
    output_middleware=middleware,
)
```

> **Note on `terminal/__init__.py` 50 KB pre-truncation limit:** Per Phase 2 locked decisions, `pentestagent/tools/terminal/__init__.py` was kept untouched to guarantee zero legacy risk. Outputs from `terminal` between 3.5 KB and 50 KB are offloaded verbatim (after redaction/ANSI/null sanitization), while outputs exceeding `MAX_OUTPUT_CHARS = 50000` are currently pre-truncated inside `terminal`. In Phase 3, `orchestrator/worker.py` (or an opt-in terminal/runtime parameter) should capture raw `CommandResult` stdout/stderr directly into `ArtifactMiddleware.process_output(..., exit_code=result.exit_code)` when full > 50 KB tool output archival is desired.

## 4. Verification Results (Real Command Outputs)

| Command | Result |
| :--- | :--- |
| `git merge --ff-only feat/orch-phase1-state` | Fast-forward `6086167..fd23878` (exit 0) |
| `.venv\Scripts\pytest.exe tests/orchestrator/ -q` (Phase 1 baseline) | **185 passed in 53.37s** (exit 0) |
| `.venv\Scripts\pytest.exe tests/orchestrator/ -q --cov=orchestrator --cov-report=term-missing` | **235 passed in 70.92s** — `orchestrator/artifacts.py` **95%**, TOTAL **96%** (exit 0) |
| `.venv\Scripts\ruff.exe check orchestrator/ tests/orchestrator/ pentestagent/tools/executor.py pentestagent/agents/base_agent.py pentestagent/workspaces/validation.py` | **All checks passed!** — 0 errors (exit 0) |
| `.venv\Scripts\pyright.exe --pythonpath g:\Blackwall\.venv\Scripts\python.exe orchestrator/ tests/orchestrator/` | **0 errors, 0 warnings, 0 informations** (exit 0) |
| `.venv\Scripts\bandit.exe -r orchestrator/` | **No issues identified.** — 2846 LOC scanned, 0 Low/Medium/High, 0 `#nosec`, 0 skipped files (exit 0) |
| `.venv\Scripts\pytest.exe tests/unit/ tests/security/ tests/orchestrator/test_artifacts.py --tb=short -q` | **1398 passed, 79 warnings in 64.47s** (exit 0; warnings are pre-existing `pytest.mark.timeout` and Python 3.14 tarfile deprecations) |

### Coverage Breakdown (`orchestrator/`)
- `orchestrator/__init__.py`: **100%** (5 stmts, 0 miss)
- `orchestrator/contracts.py`: **100%** (281 stmts, 0 miss)
- `orchestrator/state_machine.py`: **100%** (209 stmts, 0 miss)
- `orchestrator/artifacts.py`: **95%** (485 stmts, 23 miss)
- `orchestrator/db.py`: **90%** (320 stmts, 32 miss)
- **TOTAL:** **96%** (1300 stmts, 55 miss)

### Manual Static Security Audit (`orchestrator/*.py` & `orchestrator/artifacts.py`)
- `except ...: pass`: **0 found** (temp-file unlink error in `_atomic_write_bytes` logs via `logger.debug`)
- `# nosec`: **0 found**
- `assert`: **0 found**
- Path confinement: `ArtifactStore._resolve_confined_artifact_path` resolves strictly via `OrchestratorDB.get_artifact(artifact_id)`, catches `(ValidationError, ValueError)` on corrupt DB rows, rejects `\x00`, enforces `Path.resolve(strict=False).is_relative_to(campaign_artifacts_dir)` and `is_file()`, and checks `expected_campaign_id` when supplied.
- Multi-MB no-newline handling: `build_preview` clips per line and enforces `len(preview) <= max_preview_chars` while trimming inner tail lines via `t_cur.pop(0)`; `grep_artifact` chunks lines > 64 KB with overlap and enforces `grep_timeout_sec` and `grep_max_response_chars` on the serialized JSON payload.
- Invalid regex handling: `re.error` returns structured `{"ok": False, "error_code": "invalid_regex", "error": ...}` fail-closed.
- Recursive offload guard: `ArtifactPolicy.exempt_tools` includes `"grep_artifact"` and `"read_artifact_lines"`.
- Deterministic Windows handle cleanup: all file reads use `with open(..., newline="\n")`, atomic writes use `tempfile.mkstemp(dir=...)` with explicit `os.close(fd)` error guard and `with os.fdopen(fd, "wb")`, and all SQLite connections close deterministically.

## 5. Entry Point for Phase 3 (`feat/orch-phase3-worker`)

Phase 3 can branch directly from `feat/orch-phase2-artifacts` once committed:
1. **`orchestrator/stuck_breaker.py`:** Track command hashes (reusing `compute_command_hash`), exit codes, and zero-progress windows per task; transition to `TaskStatus.STUCK` via `TaskStateMachine.transition_task(...)` and persist negative knowledge via `OrchestratorDB.record_failed_attempt(...)`.
2. **`orchestrator/worker.py` (`EphemeralWorker`):** Instantiate per-task `ArtifactMiddleware` + `create_artifact_tools(store, campaign_id=...)`, enforce task `max_steps` / `max_cost_usd`, and optionally route raw `CommandResult` outputs directly to `ArtifactMiddleware` to bypass the legacy 50 KB cap in `terminal/__init__.py`.
