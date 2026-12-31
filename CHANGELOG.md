# Changelog

All notable changes to **Blackwall** (hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent)) are documented in this file.

## [Unreleased]

Live-run fixes discovered during the first `v0.1.2` multi-host NHA lab run (`192.168.128.133–137`).

### Security
- **`LocalRuntime` privilege-escalation & package-installer guard:** Added `_check_disallowed_local_commands()` in `pentestagent/runtime/runtime.py` (unwrapping `env`, `timeout`, `nice`, `nohup`, `command`, `time`) to block `sudo`/`su`/`pkexec`/`doas` and host package managers (`apt`/`apt-get`/`dpkg`/`cpan`/`cpanm`/`pip`/`npm`/etc., plus `python -m pip`) before spawning subprocesses; added `start_new_session=True` on POSIX to detach controlling TTYs and prevent interactive hangs.

### Fixed
- **Duplicate `### Executive Summary` heading in reports:** Broadened leading Executive Summary stripping regex in `pentestagent/interface/cli.py` to `^#{1,4}\s+Executive\s+Summary\s*\n+`.
- **Host registration guidance for Crew/Agent prompts:** Updated `pa_crew.jinja` and `pa_agent.jinja` so workers always persist assigned hosts via `record_fact(entity="host", ...)` and avoid `sudo`/package installers.
- **Concurrent Crew worker plan collision (`ACTIVE_TASK_PLAN`):** Isolated each worker's `TaskPlan` via `contextvars.ContextVar` in `pentestagent/tools/finish/__init__.py` and `BaseAgent._run_loop()`, while reading `agent._task_plan` in `WorkerPool._run_worker()`, preventing parallel workers sharing one hardened `runtime` from clobbering each other's plan steps and looping to `Max iterations reached`.
- **Crew `Executive Summary` grounded in `FactStore`:** Updated `finish_fn` (`pentestagent/agents/crew/tools.py`) to inject `render_facts_summary_for_prompt()` into the synthesis prompt so summaries reconcile with all verified SQLite findings instead of omitting or contradicting them.
- **TUI `/crew` budget breaker & scope propagation:** Updated `PentestAgentTUI._run_crew_mode()` (`pentestagent/interface/tui.py`) to reuse the active agent's `budget_breaker` (or construct one from CLI flags) instead of silently falling back to `.env`, and to pass `self.target` and the active workspace/agent scope instead of treating the full `/crew` prompt text as `target`/`scope`.
- **Accurate CLI loop counting (`agent` & `crew`):** Tagged pre-tool thinking messages with `has_tool_calls=True` in `BaseAgent._run_loop()`, exposed `max_iterations` and `{"phase": "iteration"}` / `max_iterations_reached` events on `CrewOrchestrator`, passed `max_iterations=effective_max_loops` to both runners, and updated `pentestagent/interface/cli.py` to count one loop per real LLM turn (and accumulate Crew `phase == "tokens"` usage).
- **Executive Summary on interrupted runs:** Fixed `print_summary()` and `generate_summary()` in `cli.py` to trigger summary synthesis whenever `has_final_summary` is false (skipping LLM calls on budget cutoffs), include structured facts and recent redacted command output, write the synthesized summary to `findings` so it renders under `## Executive Summary`, and emit a deterministic early-stop note when budget cutoffs occur after executing commands.
- **Duplicate `--unsafe-local` runtime warning:** Marked `runtime._unsafe_local_warned = True` after the CLI startup warning so `LocalRuntime.execute_command()` does not emit a third duplicate warning on the first command.

### Added
- **Multi-phase campaign orchestrator (`orchestrator/`, Phases 1–6):**
  - **Phase 1 — State & Contracts:** Strict immutable Pydantic v2 contracts (`contracts.py`), SQLite WAL Blackboard `SCHEMA_VERSION = 1` (`db.py`: `campaigns`, `tasks`, `artifacts`, `failed_attempts`, `task_events` coexisting non-destructively with `FactStore`), and iterative 3-color DFS DAG validation + crash recovery (`state_machine.py`).
  - **Phase 2 — Artifact Middleware:** Offloading middleware (`artifacts.py`) with secret redaction, atomic Windows-safe persistence, confined `grep_artifact` and `read_artifact_lines` tools added to `EXEMPT_LOCAL_TOOLS`, and optional `output_middleware` hooks in `ToolExecutor` and `BaseAgent`.
  - **Phase 3 — Loop Breaker & Ephemeral Worker:** Deterministic call/error normalizers (`stuck_breaker.py`) and isolated single-task `EphemeralWorker` (`worker.py`) with `<= 1,500`-token initial context, dual budget enforcement, and deterministic handoff fallback.
  - **Phase 4 — Brain & Runner:** Offline pure-Python `SnapshotBuilder` (`snapshot.py`: `<= 2,500` Strategist / `<= 1,500` Worker tokens), tool-less JSON `Strategist` with bounded self-repair (`strategist.py`), and cold-resumable `CampaignRunner` (`runner.py`).
  - **Phase 5 — Profiles, CLI & TUI State:** 8 canonical fail-closed tool profiles (`profiles.py`) with clean `ad-guardian` MCP degradation, `pentestagent campaign run|resume|status|inspect` CLI (`campaign_cli.py`), and decoupled TUI state/renderers (`tui_state.py`, `/campaign` commands).
  - **Phase 6 — Metrics, Stress Test & Lab Guide:** Backward-compatible `task_events` telemetry (`llm_call`, `tool_executed`, `artifact_offloaded`, `artifact_excavated`), read-only `CampaignMetricsAnalyzer` & Pydantic `CampaignBenchmarkReport` (`metrics.py`, `?mode=ro`, linear-interpolation `p95`, ANSI-free `campaign report --format md|json`), offline 27-task / 442-step / 3-cold-resume stress test (`test_stress_orchestrator.py`: `mem_delta=235.2 KB`, Win32 `handle_delta=0`, `0` re-executions), and native Windows lab guide (`docs/orchestrator-lab-validation.md`).
- **Beta `--debug` / `--debug-log` JSONL session trace:** Added `pentestagent/interface/debug_log.py` (`DebugSessionLogger`, `PENTESTAGENT_DEBUG_LOG`) wired into `pentestagent run` and `tui` to capture structured lifecycle, worker, tool, error, traceback, and Python log events under `loot/debug/*.jsonl` with recursive secret redaction.
- **Headless Crew mode flag:** Added `--mode {agent,crew}` to `pentestagent run` so custom multi-host tasks can invoke `CrewOrchestrator` directly without requiring a playbook or the TUI.
- **Full scope injection for `CrewOrchestrator`:** Rendered `## In-Scope Targets` in `pa_crew.jinja` and added the full `Scope:` list to the orchestrator's initial task message.

### Changed
- **Real-time Crew worker telemetry & appendix:** Updated `WorkerPool._run_worker()`, `cli.py`, and `tui.py` to emit redacted `thinking` snippets and every worker tool call (command, exit code, result, iteration) instead of only the first call per tool name, logging full worker commands with `[agent-N]` labels in the report's `## Technical Command Appendix`.
- **Markdown report polish:** Demoted `#`/`##` headings inside `## Executive Summary` to `###`/`####` outside fenced code blocks (`_demote_summary_headings()` in `cli.py`); added a severity breakdown summary line and collapsible `<details>` block for `[INFO]` findings under `## Verified Findings`; sorted `## Discovered Hosts & Services` naturally by IPv4/IPv6 and normalized `in_scope` to `in-scope` (`pentestagent/store/report.py`).
- **Report command appendix truncation:** Raised per-command output truncation in `<details>` blocks from `2,000` to `8,000` characters.
- **Incremental fact recording prompt:** Updated `pentestagent/agents/prompts/pa_agent.jinja` to instruct agents to persist hosts/services via `record_fact` right after discovery/enumeration phases and record verified findings as soon as confirmed.
- **Documentation refresh:** Updated `README.md`, `CLAUDE.md`, `docs/architecture.md`, `docs/cli-and-configuration.md`, `docs/testing-and-verification.md`, `docs/payg-budget.md`, `docs/ad-guardian-mcp.md`, and `docs/phases/phase-6-handoff.md` to reflect `v0.1.2`, unreleased live-lab fixes, `orchestrator/` Phases 1–6, and current verified offline test counts (`1,720` passing).

## [v0.1.2-blackwall-hardened] - 2026-12-29

Live-lab hardening and UX release addressing findings from the first live NanoGPT + VMware runs against Active Directory target `DC-AC` (`192.168.128.134`).

### Security
- **Global text secret redaction (`MEDIUM-12`):** Added `redact_secrets_in_text()` in `pentestagent/store/sqlite_store.py` (exported via `pentestagent.store`) and applied it to `LocalRuntime.execute_command()` stdout/stderr and CLI `tool_log`/report rendering.
- **Protected control-file guard in `LocalRuntime`:** Blocked local commands referencing `.env`/`.env.*` (except `.env.example`/`.env.sample`), `workspaces/.active`, `workspaces/*/meta.yaml`, and the active `PENTESTAGENT_BUDGET_LEDGER` file before spawning subprocesses.

### Added
- **Multi-target CLI scope flags:** Added `load_targets_file()` (`pentestagent/workspaces/validation.py`), `--targets-file` and `--scope` on `pentestagent run`, and `-f/--file` on `pentestagent target`. Propagated explicit scope to `PentestAgentAgent` and `CrewOrchestrator`.
- **Batch `record_fact` & multi-step `finish`:** Added `services=[...]` attachment on `entity="host"` and `entity="batch"` (`records=[...]`, max 50) in `record_fact`, plus `step_ids` and `complete_all` support in `finish`.

### Changed
- **Executive-first Markdown reports:** Reordered `pentestagent/interface/cli.py` reports to render `## Verified Findings`, `## Unverified Findings / Hypotheses`, `## Discovered Hosts & Services`, and `## Discovered Credentials (Redacted)` immediately after `## Engagement Details`, moving real execution commands into a collapsible `## Technical Command Appendix` (excluding `record_fact`, `query_facts`, `notes`, `finish`).
- **Cleaner CLI output:** Suppressed LiteLLM `Provider List:` stdout spam when `PENTESTAGENT_DEBUG` is disabled, deduplicated `--unsafe-local` startup warnings, displayed `Scope`/`Max cost`/`Max steps` in the `Starting` panel, and reported accurate `FactStore` verified/unverified counts in the summary panel.

## [v0.1.1-blackwall-hardened] - 2026-12-26

Post-audit hardening release closing **1 CRITICAL + 8 HIGH** real findings from the `v0.1.0-blackwall-hardened` read-only swarm audit (5 strict RED/GREEN TDD cycles, 1,049 tests passing offline).

### Security
- **Docker Compose hardening (`CRITICAL-1`):** Removed `privileged: true` and `SYS_ADMIN` from `pentestagent-kali` and `pentestagent-kali-arm64`; applied `cap_drop: [ALL]`, `cap_add: [NET_RAW, NET_ADMIN]`, and `security_opt: ["no-new-privileges:true"]`.
- **`DockerRuntime.copy_to_container()` (`HIGH-1`):** Eliminated shell command injection by validating `container_path` (non-empty, no null bytes), normalizing parent directories via `PurePosixPath`, and creating directories via `_exec_argv(["mkdir", "-p", "--", dir_path])`.
- **`LocalRuntime` opt-in enforcement (`HIGH-2`):** Extracted `_check_unsafe_local()` and enforced explicit `--unsafe-local` / `PENTESTAGENT_UNSAFE_LOCAL=1` gating on `browser_action()` and `proxy_action()` in addition to `execute_command()`.
- **`WorkerPool` isolation (`HIGH-3`):** Removed hardcoded `LocalRuntime()` and parent runtime teardown from `WorkerPool._run_worker()`, reusing the configured parent `runtime` and propagating active `scope` through `CrewOrchestrator`, `cli.py`, and `tui.py`.

### Fixed
- **Streaming PAYG billing (`HIGH-5`):** `LLM.generate_stream()` now requests `stream_options={"include_usage": True}` for non-Anthropic providers (with single retry if rejected), safely handles `choices=[]` usage chunks, and falls back to offline `ConversationMemory.get_total_tokens()` estimation when providers omit usage.
- **Fail-closed budget ledger (`HIGH-6`):** `_CrossProcessLedger._read_unlocked()` raises `BudgetLedgerError` when an existing ledger cannot be read, parsed, or validated; `BudgetCircuitBreaker` converts it to `BudgetExceededError(limit_type="ledger_corrupted")` without resetting cumulative spend or overwriting the corrupt file.
- **STDIO wire cap & overrun guard (`HIGH-7`):** Added a 512 KB serialized JSON-RPC 2.0 wire cap to `adg_suggest_remediation` (omitting script bodies with `scripts_included: False`, `truncated_for_size: True`, `integrity_verified: True` when exceeded) and wrapped `(asyncio.LimitOverrunError, ValueError)` cleanly in `StdioTransport.send()`.
- **Unused import cleanup:** Removed unused `import os` in `pentestagent/interface/tui.py` so `ruff check pentestagent/ mcp_servers/` passes with 0 errors.

### Changed
- **Portable packaging (`HIGH-8`):** Packaged `mcp_servers` in `pyproject.toml` (`hatchling` wheel/sdist, zero new runtime dependencies), exposed console script `blackwall-ad-guardian-mcp = "mcp_servers.ad_guardian_mcp:main"`, updated `mcp_examples/stdio/ad-guardian/mcp_servers.json` to use it, and updated `tests/unit/playbooks/test_ad_guardian_playbook.py`.
- **CI hardening (`HIGH-9`):** Updated `.github/workflows/tests.yml` to include `--cov=mcp_servers`, run blocking `ruff check pentestagent/ mcp_servers/`, add blocking `pyright` across the 14 hardened core modules, and add a `windows-latest` offline test job alongside the `ubuntu-latest` Python 3.10–3.12 matrix.
- **Documentation:** Updated `README.md` for Blackwall with upstream attribution and added `CHANGELOG.md`.

### Deferred / Known Upstream
- `pentestagent/knowledge/rag.py` (`pickle.load` in `load_index()`, pre-existing upstream `HIGH-4`) is intentionally deferred to a dedicated branch.

## [v0.1.0-blackwall-hardened] - 2026-12-26

Initial hardened Blackwall baseline across Phases 1–4 (1,018 tests passing offline).

### Added
- **Phase 1 — Critical Security Hardening:** Default hardened `DockerRuntime` (`cap_drop=["ALL"]`, `no-new-privileges:true`, `pids_limit=256`, argv `curl -- url`), shell-free opt-in `LocalRuntime`, fail-closed scope gate (`EXEMPT_LOCAL_TOOLS`), and authenticated loopback MCP HTTP/SSE server (`127.0.0.1`, `Origin` validation, timing-safe `PENTESTAGENT_MCP_TOKEN >= 32` chars, `active_sessions`).
- **Phase 2 — PAYG Cost Controls & Budget Circuit Breaker:** `pentestagent/llm/budget.py` with `MAX_COST_USD` / `MAX_STEPS` CLI & env validation, 9 built-in NanoGPT rates, pre-call fail-closed `unpriced_model` abort, Windows/POSIX locked atomic cross-process ledger, deduplicated subagent reconciliation, secret-safe usage traces and `save_system_note()`, offline `tiktoken` fallback, and optional/lazy `mcp_rag_optimizer.py`.
- **Phase 3 — Minimal SQLite Session Fact Store:** `pentestagent/store/sqlite_store.py` (`WAL`, `busy_timeout=5000`, `foreign_keys=ON`, `BEGIN IMMEDIATE`, 100% parameterized SQL), `hosts`/`services`/`credentials`/`findings` schema, `record_fact` & `query_facts` tools, automatic credential redaction, `--facts-db` / `PENTESTAGENT_FACTS_DB` propagation to child agents and STDIO MCP servers, and Verified vs Unverified report separation in CLI `--report` and TUI `/report`.
- **Phase 4 — Read-Only `ad-guardian` STDIO MCP & AD Playbook:** `mcp_servers/ad_guardian_mcp.py` (`adg_run_audit`, `adg_list_findings`, `adg_get_finding`, `adg_suggest_remediation`, `adg_attach_poc`), Schema v1.0.0 parity for `AD-001`..`AD-008`, fail-closed `manifest.sha256` + SHA-256 verification without executing scripts, canonical `external_ref` deduplication in `FactStore`, `--no-mcp` CLI flag, `ad_guardian_audit` playbook, and `mcp_examples/stdio/ad-guardian/mcp_servers.json`.
