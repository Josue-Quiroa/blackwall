# Phase 6 Handoff — Metrics, Benchmarks, Stress Test & Lab Validation

- **Branch:** `feat/orch-phase6-validation` (commit `89fc4ec`, fast-forwarded into `main` and pushed to `origin/main` and `private/main`)
- **Date:** 2026-12-31
- **Environment:** Native Windows 10/11 (PowerShell 5.1, Python 3.12.10 in `.venv\Scripts\`, no WSL)
- **Scope:** Implemented read-only benchmark analyzer (`orchestrator/metrics.py`), backward-compatible `task_events` telemetry (`worker.py`, `strategist.py`, `runner.py`), `pentestagent campaign report <campaign_id>` CLI command (`campaign_cli.py`), public package exports (`__init__.py`), unit/integration/CLI metrics tests (`tests/orchestrator/test_metrics.py`), offline 442-step stress test (`tests/orchestrator/test_stress_orchestrator.py`), operational lab validation guide (`docs/orchestrator-lab-validation.md`), and this final handoff document. **Zero edits** to `orchestrator/db.py`, `orchestrator/contracts.py`, or any file under `pentestagent/`.

## 1. Consolidation Across All 6 Phases

| Phase | Branch / Commit | Key Deliverables |
| :--- | :--- | :--- |
| **Phase 1** | `feat/orch-phase1-state` (`fd23878`) | Strict Pydantic v2 contracts (`contracts.py`), SQLite WAL blackboard `SCHEMA_VERSION = 1` (`db.py`), iterative DAG & state machine (`state_machine.py`). |
| **Phase 2** | `feat/orch-phase2-artifacts` (`408f2e8`) | Offloading middleware (`artifacts.py`), Windows-safe atomic writes, confined `grep_artifact` & `read_artifact_lines` tools. |
| **Phase 3** | `feat/orch-phase3-worker` (`0b84fc6`) | Deterministic loop/stagnation detector (`stuck_breaker.py`) and isolated single-task worker (`worker.py`). |
| **Phase 4** | `feat/orch-phase4-strategist` (`153de1e`) | Offline token-bounded `SnapshotBuilder` (`snapshot.py`), tool-less JSON `Strategist` (`strategist.py`), cold-resumable `CampaignRunner` (`runner.py`). |
| **Phase 5** | `feat/orch-phase5-profiles-ui` (`2328496`) | 8 canonical fail-closed tool profiles (`profiles.py`), `campaign run|resume|status|inspect` CLI (`campaign_cli.py`), decoupled TUI event state (`tui_state.py`). |
| **Phase 6** | `feat/orch-phase6-validation` (`89fc4ec`, merged to `main`) | Read-only `CampaignMetricsAnalyzer` & Pydantic report (`metrics.py`), backward-compatible `task_events` telemetry, `campaign report`, 442-step stress test, `docs/orchestrator-lab-validation.md`. |

## 2. Files Created / Modified in Phase 6

### Created
- `orchestrator/metrics.py` — Read-only SQLite URI analyzer (`mode=ro`, `PRAGMA query_only=ON`, no 500-row cap), Pydantic v2 `CampaignBenchmarkReport` + sub-models, linear-interpolation `p95`, JSON & Markdown exporters, secret redaction, health warnings.
- `tests/orchestrator/test_metrics.py` — 8 tests covering full KPIs, linear `p95`, budget cutoff, cold-resume integrity (positive + negative + strategist anchor safety), cross-task repeated vector detection, pre-Phase-6 DB fallbacks, read-only >500-event scaling, CLI `campaign report` (JSON without ANSI/wrapping, Markdown, `--output`, redaction, exit codes), and edge cases/health warnings.
- `tests/orchestrator/test_stress_orchestrator.py` — Offline stress test simulating 27 chained tasks across all 8 profiles, 442 accumulated steps, 26 oversized artifact offloads, 52 excavations, `StuckBreaker` pivot, 3 consecutive simulated interruptions + cold resumes, `tracemalloc` check, Win32 `GetProcessHandleCount` check, and `CampaignMetricsAnalyzer` end-to-end validation.
- `docs/orchestrator-lab-validation.md` — Native Windows PowerShell protocol for 3 isolated lab levels (simple, complex multi-vector, network/AD), parameter diagnostic/calibration table, and reproducible archival script.
- `docs/phases/phase-6-handoff.md` — This handoff document.

### Modified
- `orchestrator/strategist.py` — Added `LLMCallTelemetry`, `last_call_telemetry`, and `call_telemetry` on `StrategistOutcome` / `StrategistSchemaError` / `StrategistBudgetExceededError` without altering `Strategist.decide()`'s 4-tuple return signature.
- `orchestrator/runner.py` — Added `_record_llm_telemetry` persisting Strategist `llm_call` events anchored to the created/last task (preserving `SCHEMA_VERSION = 1` FK constraints and safe 0-task handling).
- `orchestrator/worker.py` — Added `llm_call` (for `worker` and `worker_closing`, with offline token estimation fallback), `tool_executed`, `artifact_offloaded` (with exact `raw_bytes`, `preview_bytes`, `bytes_saved`), and `artifact_excavated` events to `task_events`.
- `orchestrator/campaign_cli.py` — Registered `campaign report <campaign_id> --format md|json --output <path> --db <path>` and `handle_campaign_report()` emitting raw ANSI-free UTF-8 JSON compatible with PowerShell `ConvertFrom-Json`.
- `orchestrator/__init__.py` — Re-exported Phase 6 public symbols.

> **SQLite read-only note on Windows:** `CampaignMetricsAnalyzer._connect_readonly()` opens `file:<path>?mode=ro` with `PRAGMA query_only=ON`. Main `.db` bytes and `mtime` are untouched and write statements raise `sqlite3.OperationalError`. On WAL databases, SQLite's C library creates 0-byte `-wal`/`-shm` coordination sidecars on open even in `mode=ro`, which is required for consistent reads against live active campaigns.

## 3. Stress Test Real Results (`test_stress_orchestrator.py`)

Measured on native Windows 10/11 (Python 3.12.10, offline `ScriptedLLMProvider`, zero network calls):

| Metric | Measured Result | Configured Ceiling |
| :--- | :--- | :--- |
| Tasks completed/terminal | **27** (8 canonical profiles) | `>= 25` |
| Accumulated campaign steps | **442** | `>= 400` |
| Worker LLM calls recorded | **443** | `>= 350` |
| Strategist LLM calls recorded | **9** | `>= 5` |
| Wall-clock elapsed (with `tracemalloc`) | **39.02s** | `< 60.0s` |
| `tracemalloc` heap delta (warmup → final) | **+235.2 KB** | `< 25 MB` |
| Win32 handle delta (`GetProcessHandleCount`) | **0** | `<= 32` |
| Max Strategist snapshot tokens | **794** | `<= 2,500` |
| Max Worker initial prompt tokens | **581** | `<= 1,500` |
| Max Worker total prompt tokens | **3,949** | `<= 12,000` |
| Artifact offloads | **26** | `> 0` |
| Context bytes saved | **487,916 bytes** | `> 0` |
| Artifact excavations (`grep` + `read`) | **52** | `> 0` |
| Reconciled interruptions / cold resumes | **3** (2× `KeyboardInterrupt` + 1× hard crash) | `>= 3` |
| Completed tasks re-executed | **0** (`integrity_ok=True`) | `0` |
| Repeated vector rate (`failed_attempts`) | **0.0000 (0.0%)** | `0.0%` |
| SQLite `PRAGMA integrity_check` | **`ok`** (rename clean on Windows) | `ok` |

## 4. Full Verification & Audit Results (Real Outputs)

| Check | Result |
| :--- | :--- |
| `.venv\Scripts\pytest.exe tests/orchestrator/ -q --cov=orchestrator --cov-report=term-missing --cov-fail-under=92` | **345 passed in 220.17s**, total coverage **96.67%** (exit 0) |
| `.venv\Scripts\ruff.exe check orchestrator/ tests/orchestrator/` | **All checks passed!** — 0 errors (exit 0) |
| `.venv\Scripts\pyright.exe --pythonpath g:\Blackwall\.venv\Scripts\python.exe orchestrator/ tests/orchestrator/` | **0 errors, 0 warnings, 0 informations** (exit 0) |
| `.venv\Scripts\bandit.exe -r orchestrator/` | **No issues identified.** — 9,068 LOC scanned, 0 Low/Medium/High, 0 `#nosec`, 0 skipped files (exit 0) |
| Static AST scan (`orchestrator/*.py`) | `files=14 assert=0 except_pass=0 nosec=0` (exit 0) |
| `gitleaks detect` | **Not installed** in current environment (`Get-Command gitleaks` returned empty) |
| `pip-audit` | **Not installed** in current environment (`Get-Command pip-audit` and `pip list` returned empty) |
| `.venv\Scripts\pytest.exe tests/unit/ tests/security/ --tb=short -q` | **1,352 passed, 79 warnings in 58.77s** (exit 0; pre-existing `pytest.mark.timeout` and Python 3.14 tarfile warnings) |

### Final Coverage Breakdown (`orchestrator/`)

| Module | Stmts | Miss | Cover |
| :--- | ---: | ---: | ---: |
| `orchestrator\__init__.py` | 14 | 0 | **100%** |
| `orchestrator\contracts.py` | 281 | 0 | **100%** |
| `orchestrator\state_machine.py` | 209 | 0 | **100%** |
| `orchestrator\stuck_breaker.py` | 197 | 0 | **100%** |
| `orchestrator\strategist.py` | 271 | 3 | **99%** |
| `orchestrator\tui_state.py` | 216 | 4 | **98%** |
| `orchestrator\profiles.py` | 112 | 3 | **97%** |
| `orchestrator\campaign_cli.py` | 494 | 17 | **97%** |
| `orchestrator\metrics.py` | 459 | 15 | **97%** |
| `orchestrator\snapshot.py` | 349 | 9 | **97%** |
| `orchestrator\runner.py` | 258 | 10 | **96%** |
| `orchestrator\worker.py` | 535 | 24 | **96%** |
| `orchestrator\artifacts.py` | 485 | 23 | **95%** |
| `orchestrator\db.py` | 320 | 32 | **90%** |
| **TOTAL** | **4,200** | **140** | **96.67%** |

## 5. PowerShell Commands for First Real Isolated Lab Run

See [orchestrator-lab-validation.md](../orchestrator-lab-validation.md) for the full 3-level protocol and tuning table. Quick start for Level 1 in native PowerShell 5.1:

```powershell
$LabRun = "lab-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
$DbPath = ".\loot\benchmarks\$LabRun\campaign.db"
$WsDir  = ".\loot\benchmarks\$LabRun\artifacts"
New-Item -ItemType Directory -Force -Path ".\loot\benchmarks\$LabRun" | Out-Null

$env:PENTESTAGENT_MODEL = "z-ai/glm-5.3-flash-cybersecurity"
$env:MAX_COST_USD = "0.50"

# 1. Start Level 1 isolated lab campaign (press Ctrl+C mid-run to verify exit 130)
.venv\Scripts\pentestagent.exe campaign run `
  --target <LAB_HOST_IP> `
  --max-cost 0.50 `
  --max-steps 40 `
  --max-planner-cycles 10 `
  --name "Nivel 1 Smoke" `
  --db $DbPath `
  --workspace-dir $WsDir

# 2. Check status and resume in cold start
$CampaignId = "<CAMPAIGN_ID>"
.venv\Scripts\pentestagent.exe campaign status $CampaignId --db $DbPath
.venv\Scripts\pentestagent.exe campaign resume $CampaignId --db $DbPath --workspace-dir $WsDir

# 3. Export benchmark report (Markdown + JSON parsed natively in PowerShell)
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format md   --db $DbPath --output ".\loot\benchmarks\$LabRun\report.md"
.venv\Scripts\pentestagent.exe campaign report $CampaignId --format json --db $DbPath --output ".\loot\benchmarks\$LabRun\report.json"
$Report = .venv\Scripts\pentestagent.exe campaign report $CampaignId --format json --db $DbPath | ConvertFrom-Json
$Report | Select-Object campaign_id, campaign_status, steps_used, health_warnings
```
