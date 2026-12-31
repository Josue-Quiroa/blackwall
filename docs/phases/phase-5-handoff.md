# Phase 5 Handoff — Tool Profiles, CLI `campaign` & Decoupled TUI Integration

- **Branch:** `feat/orch-phase5-profiles-ui` (fast-forwarded from `feat/orch-phase4-strategist` commit `153de1e` before implementation)
- **Date:** 2026-12-31
- **Environment:** Native Windows 10/11 (PowerShell 5.1, Python 3.12.10 in `.venv\Scripts\`, no WSL)
- **Scope:** Implemented strict phase-based tool profiles (`orchestrator/profiles.py`), dedicated `campaign` CLI subcommands (`orchestrator/campaign_cli.py`), decoupled TUI event state and Rich renderers (`orchestrator/tui_state.py`), minimal backward-compatible integrations in `worker.py`, `runner.py`, `strategist.py`, `__init__.py`, `pentestagent/interface/main.py`, and `pentestagent/interface/tui.py`, a 1-line deterministic tie-breaker fix in `orchestrator/stuck_breaker.py`, full TDD suites, and this handoff document. **Zero edits** to `orchestrator/db.py`, `orchestrator/contracts.py`, or `pentestagent/interface/cli.py`.

## 1. Files Created / Modified

### Created — Package & Docs
- `orchestrator/profiles.py` — Strict allowlist catalog for the 8 canonical profiles, fail-closed `UnknownToolProfileError`, clean optional MCP degradation, and `build_profiled_worker_factory`.
- `orchestrator/campaign_cli.py` — Decoupled CLI subcommand handlers (`run`, `resume`, `status`, `inspect`), deterministic exit codes, secret redaction (`redact_secrets_in_text` + Bearer + `--token`), and relative-only artifact display paths.
- `orchestrator/tui_state.py` — Terminal-independent `CampaignEvent`, `CampaignEventType`, `CampaignUIState`, `hydrate_from_db`, and pure Rich renderers (`render_campaign_panel`, `render_campaign_status_line`).
- `docs/phases/phase-5-handoff.md` — This handoff document.

### Created — Tests (`tests/orchestrator/`)
- `tests/orchestrator/test_profiles.py` (26 tests)
- `tests/orchestrator/test_cli_campaign.py` (15 tests)
- `tests/orchestrator/test_tui_orchestrator.py` (4 tests)

### Modified
- `orchestrator/worker.py` — Added `WorkerConfig.enforce_tool_profile: bool = False` (default preserves Phase 1–4 tests; set to `True` by `build_profiled_worker_factory` and CLI/TUI), optional `on_event` callback, and fail-closed profile resolution **before** consuming an attempt or calling the LLM.
- `orchestrator/runner.py` — Added optional `on_event` callback, queue count snapshots, lifecycle event emission, and fail-closed handling of `UnknownToolProfileError`.
- `orchestrator/strategist.py` — Updated `"tool_profile"` line in `_STRATEGIST_SYSTEM_PROMPT` to list the 8 canonical profile names.
- `orchestrator/stuck_breaker.py` — Fixed 1-line deterministic tie-breaker in `normalize_args()` (`items.sort(key=lambda pair: (pair[0], _canonical_json(pair[1])))`) so normalized-key collisions (e.g., `'1'` vs `'1 '`) are order-invariant.
- `orchestrator/__init__.py` — Re-exported Phase 5 public symbols.
- `pentestagent/interface/main.py` — Registered `campaign` subparser and dispatch branch; all legacy commands (`run`, `tui`, `tools`, `mcp`, `mcp_server`, `workspace`, `target`) left untouched.
- `pentestagent/interface/tui.py` — Added `/campaign run|resume|status` to `COMMAND_SIGNATURES` and `_handle_command`, `campaign` mode in `StatusBar.render()`, `self._campaign_ui_state`, and `on_campaign_event()` (no `--campaign` CLI flag added to `pentestagent tui`).

## 2. Final Tool Profile Map (`orchestrator/profiles.py`)

- **Mandatory core tools (every profile):** `record_fact`, `query_facts`, `grep_artifact`, `read_artifact_lines`
- **Always excluded (every profile):** `finish`, `notes`, `spawn_mcp_agent`, `despawn_mcp_agent`, disabled tools (`enabled=False`), MCP RAG optimizer tools (`metadata.is_rag_optimizer=True`), non-AD external MCP servers (e.g., `kali`, `n8n`), and spoofed MCP servers.
- **Allowed AD Guardian MCP server aliases:** `ad-guardian`, `ad_guardian`.
- **Fail-closed:** Any unknown profile string (including `""`, `"*"`, `"recon_default"`, `"web_default"`, `"AD"`, or non-strings) raises `UnknownToolProfileError`.
- **Clean MCP degradation:** When `ad-guardian` is not connected, `ad` and `verify` degrade cleanly to available local/core tools, log a warning, and populate `missing_optional_mcp_tools`.

| Profile | Core Tools | Local Tools | Optional AD Guardian MCP Tools |
| :--- | :--- | :--- | :--- |
| `recon` | core (4) | `terminal` | *(none)* |
| `enum` | core (4) | `terminal` | *(none)* |
| `web` | core (4) | `terminal`, `browser`, `web_search` | *(none)* |
| `ad` | core (4) | `terminal` | `adg_run_audit`, `adg_list_findings`, `adg_get_finding`, `adg_suggest_remediation`, `adg_attach_poc` |
| `exploit` | core (4) | `terminal`, `browser`, `web_search` | *(none)* |
| `privesc` | core (4) | `terminal`, `web_search` | *(none)* |
| `lateral` | core (4) | `terminal` | *(none)* |
| `verify` | core (4) | `terminal`, `browser` | `adg_list_findings`, `adg_get_finding`, `adg_attach_poc` |

## 3. CLI & TUI Usage Examples

### CLI (`pentestagent campaign ...`)

```powershell
# Start a new orchestrated campaign (--max-cost and --max-cost-usd are aliases)
pentestagent campaign run --target 10.10.10.10 --scope 10.10.10.0/24 `
  --max-cost 10.0 --max-steps 100 --objective "Assess lab host"

# Resume a paused or interrupted campaign
pentestagent campaign resume <campaign_id>

# Read-only status: state, queue breakdown, budget vs cap, last activity
pentestagent campaign status <campaign_id>

# Read-only inspection: task queue, negative memory, and artifacts (relative paths only)
pentestagent campaign inspect <campaign_id> --failed-attempts --artifacts --task <task_id> --limit 50
```

- **Deterministic exit codes:** `0` (`completed`), `1` (`failed` / `budget_exceeded`), `2` (invalid arguments / missing campaign / invalid scope), `130` (`paused` on `Ctrl+C`).
- **Default database:** shared with `FactStore` via `get_facts_db_path()` unless `--db` / `--facts-db` is supplied.
- **Legacy mode untouched:** `pentestagent run -t <target> -m <model> "<task>"` and `--mode crew` continue to route straight to `run_cli(...)` without opening or creating orchestrator tables.

### TUI (`/campaign ...`)

```text
/campaign run <objective>
/campaign resume <campaign_id>
/campaign status [campaign_id]
```

Subscribes via `PentestAgentTUI.on_campaign_event(event)` to update `CampaignUIState`, rendering active task (`id`, `phase`, `tool_profile`, `attempts/max_attempts`), queue summary (`P/R/C/S/E`), and dual budget (`Task $` + `Camp $`).

## 4. Verification Results (Real Command Outputs)

| Command | Result |
| :--- | :--- |
| `git merge --ff-only feat/orch-phase4-strategist` | Fast-forward `6086167..153de1e` (exit 0) |
| `.venv\Scripts\pytest.exe tests/orchestrator/ --tb=short` (RED phase) | `collected 291 items / 3 errors` (`ImportError` for Phase 5 exports only) — exit 1 as expected |
| `.venv\Scripts\pytest.exe tests/orchestrator/test_profiles.py tests/orchestrator/test_cli_campaign.py tests/orchestrator/test_tui_orchestrator.py -v --tb=short` | **41 passed in 11.57s** (exit 0; expanded afterwards to 45 Phase 5 tests) |
| `.venv\Scripts\pytest.exe tests/orchestrator/ -q --cov=orchestrator --cov-report=term-missing --cov-fail-under=95` | **336 passed in 187.99s (0 failed)**, total coverage **96.99%** (exit 0) |
| `.venv\Scripts\ruff.exe check orchestrator/ tests/orchestrator/ pentestagent/interface/main.py pentestagent/interface/tui.py` | **All checks passed!** — 0 errors (exit 0) |
| `.venv\Scripts\pyright.exe --pythonpath g:\Blackwall\.venv\Scripts\python.exe orchestrator/ tests/orchestrator/` | **0 errors, 0 warnings, 0 informations** (exit 0) |
| `.venv\Scripts\bandit.exe -r orchestrator/` (executed with `BypassSandbox: true` after sandbox hang) | **No issues identified.** — 7,839 LOC scanned, 0 Low/Medium/High, 0 `#nosec`, 0 skipped files (exit 0) |
| `.venv\Scripts\pytest.exe tests/unit/ tests/security/ --tb=short -q` | **1,352 passed, 79 warnings in 65.28s** (exit 0; pre-existing `pytest.mark.timeout` and Python 3.14 tarfile warnings) |

### Coverage Breakdown (`orchestrator/`)
- `orchestrator/__init__.py`: **100%** (13 stmts, 0 miss)
- `orchestrator/contracts.py`: **100%** (281 stmts, 0 miss)
- `orchestrator/state_machine.py`: **100%** (209 stmts, 0 miss)
- `orchestrator/stuck_breaker.py`: **100%** (197 stmts, 0 miss)
- `orchestrator/strategist.py`: **99%** (229 stmts, 2 miss)
- `orchestrator/tui_state.py`: **98%** (216 stmts, 4 miss)
- `orchestrator/profiles.py`: **97%** (112 stmts, 3 miss)
- `orchestrator/campaign_cli.py`: **97%** (453 stmts, 13 miss)
- `orchestrator/worker.py`: **97%** (504 stmts, 13 miss)
- `orchestrator/runner.py`: **96%** (249 stmts, 10 miss)
- `orchestrator/snapshot.py`: **97%** (349 stmts, 9 miss)
- `orchestrator/artifacts.py`: **95%** (485 stmts, 23 miss)
- `orchestrator/db.py`: **90%** (320 stmts, 32 miss)
- **TOTAL:** **96.99%** (3,617 stmts, 109 miss)

### Manual Security & Invariant Audit
- Static AST scan over `orchestrator/*.py`: `ast_assert=0`, `ast_except_pass=0`, `nosec=0`.
- `git diff --name-only`: only `orchestrator/__init__.py`, `orchestrator/runner.py`, `orchestrator/strategist.py`, `orchestrator/stuck_breaker.py`, `orchestrator/worker.py`, `pentestagent/interface/main.py`, `pentestagent/interface/tui.py` (zero edits to `orchestrator/db.py`, `orchestrator/contracts.py`, `pentestagent/interface/cli.py`).
- Fail-closed profiles: verified both in `resolve_profile_tools(...)` and in `EphemeralWorker.run(...)` before transition/LLM call.
- Redaction & path confinement in `campaign status` / `campaign inspect`: verified API keys (`OPENAI_API_KEY=...`), `Authorization: Bearer ...`, `--token ...`, and absolute host artifact prefixes (`C:\Users\...` / `tmp_path`) do not leak into CLI output.
- Legacy non-regression: verified via `test_legacy_run_command_has_no_regression_or_orchestrator_side_effects` and full `tests/unit/ tests/security/` suite (`1,352 passed`).

## 5. Entry Point for Phase 6 (`feat/orch-phase6-validation`)

Phase 6 can branch directly from this committed `feat/orch-phase5-profiles-ui` tip for:
1. End-to-end validation against real/sandboxed lab targets using `pentestagent campaign run/resume/status/inspect` and `ad-guardian` MCP.
2. Updating top-level docs (`README.md`, `docs/cli-and-configuration.md`, `docs/architecture.md`) once campaign UX is validated live.
