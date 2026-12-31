# Blackwall — CLAUDE.md

## Project Overview

**Blackwall** (release tag `v0.1.2-blackwall-hardened` + unreleased live-lab fixes; `pyproject.toml` retains upstream `name = "pentestagent"`, `version = "0.2.0"`) is a hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent) for scoped AI-assisted penetration testing and read-only Active Directory posture auditing.

It wraps LiteLLM for provider-agnostic LLM access, exposes a Textual TUI, headless CLI, and MCP server interface, and adds fail-closed security, PAYG budget controls, a stdlib SQLite `FactStore`, and the packaged `blackwall-ad-guardian-mcp` STDIO server.

## Tech Stack

- **Python `>=3.10`**, packaged with Hatchling (`pyproject.toml` packages `pentestagent`, `mcp_servers`, and `orchestrator`)
- **LiteLLM** — provider-agnostic LLM wrapper with `reasoning_content` continuity and PAYG `BudgetCircuitBreaker`
- **SQLite (stdlib `sqlite3`)** — WAL session `FactStore` (`hosts`, `services`, redacted `credentials`, `findings`) coexisting with `orchestrator/` Blackboard (`SCHEMA_VERSION = 1`: `campaigns`, `tasks`, `artifacts`, `failed_attempts`, `task_events`)
- **Textual / Rich / argparse** — TUI and CLI (`pentestagent/interface/`)
- **Playwright** — browser automation tool (gated by `--unsafe-local` in `LocalRuntime`)
- **MCP (Model Context Protocol)** — client (`MCPManager`) and server (`stdio` default, loopback-only authenticated `sse`), plus `mcp_servers/ad_guardian_mcp.py`
- **FAISS + sentence-transformers** — optional RAG engine (`pip install -e ".[rag]"`)

## Hardened Defaults & Security Invariants

Never weaken these invariants without explicit approval and matching tests:

- **`DockerRuntime` is the default** (`cap_drop=["ALL"]`, `cap_add=[]` unless VPN is configured, `security_opt=["no-new-privileges:true"]`, `pids_limit=256`, shell-free `argv` execution including `copy_to_container()`).
- **`LocalRuntime` requires explicit opt-in** (`--unsafe-local`, `allow_unsafe_local=True`, or `PENTESTAGENT_UNSAFE_LOCAL=1`). `_check_unsafe_local()` guards `execute_command()`, `browser_action()`, and `proxy_action()`; `_check_protected_local_paths()` blocks `.env`/`.env.*` (except templates), `workspaces/.active`, `workspaces/*/meta.yaml`, and the active budget ledger; `_check_disallowed_local_commands()` blocks privilege escalation (`sudo`, `su`, `pkexec`, `doas`) and host package installers (`apt*`, `dpkg`, `cpan*`, `pip*`, `npm`, `python -m pip`, etc.); stdout/stderr pass through `redact_secrets_in_text()`; POSIX subprocesses run with `start_new_session=True`; execution uses `asyncio.create_subprocess_exec` with no shell.
- **Scope Gate is strictly fail-closed** across `BaseAgent`, `ToolExecutor`, `WorkerPool`, `spawn_child_agent`, and `mcp_tools`. Only local tools are exempt:
  `EXEMPT_LOCAL_TOOLS = frozenset({"finish", "notes", "record_fact", "query_facts", "grep_artifact", "read_artifact_lines"})`.
  Never add network, shell, browser, or `adg_*` tools to this set.
- **MCP HTTP/SSE server is loopback-only and authenticated:** `--type stdio` is the default. `--type sse` enforces `--host 127.0.0.1`, `PENTESTAGENT_MCP_TOKEN >= 32` chars (`hmac.compare_digest`), loopback `Origin` (`403` on mismatch), and issued `active_sessions`. `ToolServer` defaults to `127.0.0.1`.
- **Crew `WorkerPool` isolation:** Always reuse parent `runtime` (never instantiate `LocalRuntime()` directly), propagate active `scope`, isolate per-worker `TaskPlan` state via `ACTIVE_TASK_PLAN` (`ContextVar` in `pentestagent/tools/finish/__init__.py`), and emit redacted command/thinking telemetry for every worker tool call.
- **Secret-redacted beta diagnostics:** `DebugSessionLogger` (`pentestagent/interface/debug_log.py`, enabled via `--debug`, `--debug-log`, or `PENTESTAGENT_DEBUG_LOG`) writes structured JSONL events with recursive `redact_secrets_in_text()` sanitization.
- **PAYG `BudgetCircuitBreaker` is fail-closed:** Unpriced models abort pre-call (`limit_type="unpriced_model"`) when `MAX_COST_USD` is active; unreadable/corrupt ledgers raise `BudgetExceededError(limit_type="ledger_corrupted")`. Keep `save_system_note()` and `notes.json` compatible.
- **Read-only `ad-guardian` MCP:** 5 bounded tools (`adg_run_audit`, `adg_list_findings`, `adg_get_finding`, `adg_suggest_remediation`, `adg_attach_poc`), zero PowerShell execution (`execution_performed: False`, `requires_human_review: True`), SHA-256 `manifest.sha256` verification, and 512 KB serialized JSON-RPC wire cap.
- **`orchestrator/` invariants (Phases 1–6):** Keep `SCHEMA_VERSION = 1` non-destructively separate from `FactStore`'s `schema_meta`; enforce the 8 canonical tool profiles fail-closed (`UnknownToolProfileError`); keep `SnapshotBuilder` 100% offline; keep `CampaignMetricsAnalyzer` strictly read-only (`?mode=ro`, `PRAGMA query_only=ON`); and maintain `0` `ruff`/`pyright`/`bandit` issues, `0` `#nosec`, `0` `assert`, `0` `except: pass`, and `>= 92%` coverage (`96.67%` verified).

## Repository Layout

```text
pentestagent/
  agents/         # BaseAgent, pa_agent, crew (CrewOrchestrator + WorkerPool), state
  config/         # Settings singleton and constants
  interface/      # main.py (argparse CLI), cli.py, debug_log.py, initializer.py, tui.py
  knowledge/      # ShadowGraph, indexer, rag (note: pickle.load deferred), embeddings
  llm/            # LiteLLM wrapper, budget.py (BudgetCircuitBreaker), memory.py, utils.py
  mcp/            # MCPManager, StdioTransport, mcp_rag_optimizer.py, server/
  playbooks/      # thp3_recon, thp3_network, thp3_web, ad_guardian_audit
  runtime/        # docker_runtime.py, runtime.py (LocalRuntime), tool_server.py
  store/          # sqlite_store.py (FactStore WAL), report.py (Verified vs Unverified)
  tools/          # terminal, browser, web_search, notes, facts, finish, mcp_agent
  workspaces/     # manager.py, utils.py, validation.py (fail-closed scope gate)
orchestrator/
  contracts.py, db.py, state_machine.py, artifacts.py
  stuck_breaker.py, worker.py, snapshot.py, strategist.py
  runner.py, profiles.py, campaign_cli.py, tui_state.py, metrics.py
mcp_servers/
  ad_guardian_mcp.py   # Packaged STDIO server (blackwall-ad-guardian-mcp)
mcp_examples/
  stdio/ad-guardian/   # Portable mcp_servers.json example
docs/                  # architecture, cli-and-configuration, payg-budget, ad-guardian-mcp, testing-and-verification, orchestrator-lab-validation, phases/
tests/                 # unit/, security/, orchestrator/, integration/, test_mcp_scaffold.py
```

## Console Scripts & Common Commands

```bash
pentestagent                                     # Launch TUI (DockerRuntime default)
pentestagent run --targets-file targets.txt --report auto "Enumerate services"
pentestagent run --mode crew --targets-file targets.txt --debug --report auto "Assess lab hosts"
pentestagent run -t dc01.corp.local --playbook ad_guardian_audit --facts-db ./loot/facts.db --report auto
pentestagent run -t 127.0.0.1 --unsafe-local --no-mcp "Check local service"
pentestagent mcp_server --type stdio             # Default MCP server transport
pentestagent mcp_server --type sse --host 127.0.0.1 --port 8080 --docker
pentestagent campaign run -t 10.10.10.10 --scope 10.10.10.0/24 --max-cost 5.00 --max-steps 100
pentestagent campaign resume <campaign_id>
pentestagent campaign status <campaign_id>
pentestagent campaign inspect <campaign_id> --failed-attempts --artifacts
pentestagent campaign report <campaign_id> --format json --output ./report.json
blackwall-ad-guardian-mcp                        # Read-only ad-guardian STDIO MCP server
```

Key flags: `--mode`, `--targets-file`, `--scope`, `--debug`, `--debug-log`, `--max-cost-usd`, `--max-steps`, `--pricing-file`, `--budget-ledger`, `--facts-db`, `--no-mcp`, `--unsafe-local`, `--docker`.

Note: `pentestagent mcp enable` / `disable` currently call an unimplemented `MCPManager.set_enabled(...)` method (pre-existing upstream bug).

## Verification & Development

Offline checks matching `.github/workflows/tests.yml`:

```bash
pip install -e ".[dev]"
pytest tests/ --tb=short -q
pytest tests/orchestrator/ -q --cov=orchestrator --cov-fail-under=92
ruff check pentestagent/ mcp_servers/ orchestrator/ tests/orchestrator/
pyright orchestrator/ tests/orchestrator/
bandit -r orchestrator/
pyright \
  mcp_servers/ad_guardian_mcp.py \
  pentestagent/playbooks/ad_guardian_audit.py \
  pentestagent/store/sqlite_store.py \
  pentestagent/store/report.py \
  pentestagent/tools/facts/__init__.py \
  pentestagent/llm/budget.py \
  pentestagent/llm/memory.py \
  pentestagent/llm/utils.py \
  pentestagent/mcp/mcp_rag_optimizer.py \
  pentestagent/mcp/server/mcp_tools.py \
  pentestagent/mcp/server/mcp_transport_streamable_http.py \
  pentestagent/tools/notes/__init__.py \
  pentestagent/workspaces/validation.py \
  pentestagent/runtime/tool_server.py
```

## Legal & Attribution

Only use against systems with **explicit written authorization**. Unauthorized access is illegal. MIT License — hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent).
