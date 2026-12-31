# Architecture & Security Model

[← Back to README](../README.md) · [CLI & Configuration](cli-and-configuration.md) · [PAYG Budget](payg-budget.md) · [ad-guardian MCP](ad-guardian-mcp.md)

Blackwall layers fail-closed runtime isolation, scope enforcement, PAYG budget controls, and structured evidence persistence around the upstream `GH05TCREW/pentestagent` agent architecture.

---

## Execution Modes

| Mode | Entry Point | Core Class | Behavior |
| :--- | :--- | :--- | :--- |
| **Assist** | TUI `/assist <task>` | `PentestAgentAgent` | Single-turn instruction with tool execution |
| **Agent** | `pentestagent run` / TUI `/agent <task>` | `BaseAgent` (`pa_agent`) | Autonomous loop counting 1 iteration per real LLM turn up to `--max-loops` (default `30`) |
| **Crew** | `pentestagent run --mode crew` / TUI `/crew <task>` / `thp3_*` playbooks | `CrewOrchestrator` + `WorkerPool` | Multi-agent orchestration with full `scope` prompt injection, `ContextVar`-isolated worker plans, live worker telemetry, `FactStore`-grounded synthesis, and `ShadowGraph` context |
| **Interact** | TUI `/interact <task>` | `PentestAgentAgent` | Guided interactive session with streaming output |
| **Campaign** | `pentestagent campaign run\|resume\|status\|inspect\|report` / TUI `/campaign` | `CampaignRunner` + `Strategist` + `EphemeralWorker` | Cold-resumable multi-phase DAG orchestration backed by SQLite WAL Blackboard, bounded snapshots, artifact offloading, and benchmark metrics |
| **MCP Server** | `pentestagent mcp_server` | `MCPRouter` + `mcp_tool_registry` | Exposes PentestAgent tools over `stdio` (default) or loopback `sse` |

---

## Multi-Agent & Subagent Flow

In Crew mode, `WorkerPool` reuses the parent `runtime`, propagates the active `scope`, isolates each worker's `TaskPlan` via `ACTIVE_TASK_PLAN` (`ContextVar` in `pentestagent/tools/finish/__init__.py`) so parallel workers never clobber each other's plan steps, and emits redacted `thinking` and per-invocation `tool` telemetry (command, exit code, result, iteration) to both the live console/TUI and the report's Technical Command Appendix. Crew `finish` synthesis reads `render_facts_summary_for_prompt()` from `FactStore` so verified findings are never omitted or contradicted. Hierarchical child agents spawned via `spawn_mcp_agent` run as STDIO MCP subprocesses with clamped budget limits and a shared SQLite `FactStore`.

```mermaid
flowchart TD
    Init["initializer.py / cli.py"] --> Parent["Parent Agent (BaseAgent or CrewOrchestrator)"]
    Parent --> Pool["WorkerPool (reuses parent runtime + active scope)"]
    Parent --> Spawn["spawn_mcp_agent (child STDIO MCP subprocess)"]
    Pool --> W1["Worker 1 (agent-0)"]
    Pool --> W2["Worker 2 (agent-1)"]
    Spawn --> Child["Child pentestagent mcp_server --type stdio"]
    W1 --> Gate["Scope Gate + BudgetCircuitBreaker"]
    W2 --> Gate
    Child --> Ledger["Shared JSON Budget Ledger (--budget-ledger)"]
    Child --> Facts["Shared SQLite FactStore (--facts-db / PENTESTAGENT_FACTS_DB)"]
    W1 --> Facts
    W2 --> Facts
    Parent --> Notes["loot/notes.json (feeds ShadowGraph in Crew mode)"]
```

---

## Defense-in-Depth Security Layers

| Layer | Module | Hardened Invariant |
| :--- | :--- | :--- |
| **Container Runtime** | `pentestagent/runtime/docker_runtime.py` | Default runtime; `cap_drop=["ALL"]`, `cap_add=[]` (adds `NET_ADMIN` only when `vpn_config` is set), `security_opt=["no-new-privileges:true"]`, `pids_limit=256`, `copy_to_container()` uses `PurePosixPath` + `_exec_argv(["mkdir", "-p", "--", dir_path])` |
| **Compose Profiles** | `docker-compose.yml` | `pentestagent-kali` and `pentestagent-kali-arm64` drop `privileged: true` and `SYS_ADMIN`; apply `cap_drop: [ALL]`, `cap_add: [NET_RAW, NET_ADMIN]`, `security_opt: ["no-new-privileges:true"]` |
| **Local Opt-In Runtime** | `pentestagent/runtime/runtime.py` | `_check_unsafe_local()` blocks `execute_command()`, `browser_action()`, and `proxy_action()` unless `allow_unsafe_local=True` or `PENTESTAGENT_UNSAFE_LOCAL=1`; `_check_protected_local_paths()` blocks access to `.env`/`.env.*` (except templates), `workspaces/.active`, `workspaces/*/meta.yaml`, and active budget ledgers; `_check_disallowed_local_commands()` blocks `sudo`/`su`/`pkexec`/`doas` and host package installers (`apt*`, `dpkg`, `cpan*`, `pip*`, `npm`, `python -m pip`, etc.); `start_new_session=True` on POSIX detaches controlling TTYs; `redact_secrets_in_text()` sanitizes stdout/stderr; shell-free `asyncio.create_subprocess_exec` + `_parse_safe_argv` |
| **Beta Debug Trace** | `pentestagent/interface/debug_log.py` | `DebugSessionLogger` (`--debug` / `--debug-log` / `PENTESTAGENT_DEBUG_LOG`) records structured JSONL events, project `DEBUG+` logs, global `WARNING+` logs, and exception tracebacks with recursive `redact_secrets_in_text()` sanitization |
| **Scope Gate** | `pentestagent/workspaces/validation.py` | `enforce_scope()` fails closed on empty/malformed scopes or out-of-scope targets; inspects structured target keys (`gather_candidate_targets`) and free-text commands (`gather_command_targets`) |
| **MCP HTTP/SSE Auth** | `pentestagent/mcp/server/mcp_transport_streamable_http.py` | `validate_http_bind_host()` allows only `127.0.0.1`; `resolve_mcp_auth_token()` requires `PENTESTAGENT_MCP_TOKEN >= 32` chars (`hmac.compare_digest`); loopback `Origin` returns `403` on mismatch; unissued sessions rejected |
| **Local Tool Server** | `pentestagent/runtime/tool_server.py` | Defaults bind host to `127.0.0.1` |

### Exempt Local Tools

Only strictly local session tools bypass `enforce_scope()`. No shell, browser, network, or `adg_*` tools are exempt.

```python
EXEMPT_LOCAL_TOOLS: frozenset[str] = frozenset(
    {
        "finish",
        "notes",
        "record_fact",
        "query_facts",
        "grep_artifact",
        "read_artifact_lines",
    }
)
```

---

## Multi-Phase Campaign Orchestrator (`orchestrator/`)

The `orchestrator/` package implements a cold-resumable, fail-closed multi-phase execution engine that coexists non-destructively with `FactStore` and leaves legacy single-agent/Crew commands unchanged:

- **Blackboard SQLite WAL (`orchestrator/db.py`, `SCHEMA_VERSION = 1`):** Tracks migrations in `orchestrator_schema_migrations` (never modifying `schema_meta` or `FactStore` tables) across 5 tables: `campaigns`, `tasks`, `artifacts`, `failed_attempts`, and `task_events`. Uses `PRAGMA busy_timeout=5000`, `journal_mode=WAL`, `foreign_keys=ON`, `BEGIN IMMEDIATE`, and `PRAGMA wal_checkpoint(TRUNCATE)` on `close()` for clean Windows teardown.
- **Strict Contracts & Iterative State Machine (`contracts.py`, `state_machine.py`):** Pydantic v2 `OrchestratorModel` (`extra="forbid"`, `strict=True`, `frozen=True`, `allow_inf_nan=False`), non-recursive 3-color DFS `validate_dag()`, auto-exhaustion when `attempts >= max_attempts`, and idempotent `reconcile_interrupted_tasks()` for crash recovery.
- **Artifact Offloading & Excavation (`artifacts.py`):** `ArtifactMiddleware` writes sanitized/redacted oversized outputs (`> 3,500` chars or `> 80` lines) atomically to `<workspace>/campaigns/<campaign_id>/artifacts/<task_id>/`, returning bounded head/tail previews. Workers excavate via isolated, path-confined `grep_artifact` and `read_artifact_lines` tools (exempt from recursive offload and scope checks).
- **Loop Detection & Ephemeral Workers (`stuck_breaker.py`, `worker.py`):** `StuckBreaker` tracks normalized call/error signatures and evidence progress (`WARN`, `NUDGE_PIVOT`, `ABORT_STUCK`). `EphemeralWorker` runs each task with clean LLM history, `<= 1,500`-token initial context, dual budget enforcement (global `BudgetCircuitBreaker` + local task caps), and cheap closing synthesis with deterministic fallback.
- **Bounded Planner & Campaign Loop (`snapshot.py`, `strategist.py`, `runner.py`):** `SnapshotBuilder` is 100% offline/pure-Python (`<= 2,500` Strategist / `<= 1,500` Worker tokens) prioritizing confirmed facts and negative memory (`failed_attempts`). `Strategist` is tool-less JSON with bounded self-repair and atomic `BEGIN IMMEDIATE` DAG mutations. `CampaignRunner` coordinates cold resumption, deadlock brakes, and `KeyboardInterrupt` pause.
- **Fail-Closed Tool Profiles & UI (`profiles.py`, `campaign_cli.py`, `tui_state.py`):** Maps the 8 canonical phases (`recon`, `enum`, `web`, `ad`, `exploit`, `privesc`, `lateral`, `verify`) to explicit allowlists (unknown profiles raise `UnknownToolProfileError`), cleanly degrades optional `ad-guardian` MCP tools when disconnected, and emits decoupled `CampaignEvent` updates for Rich/TUI rendering.
- **Read-Only Benchmark Telemetry (`metrics.py`):** `worker.py`, `strategist.py`, and `runner.py` record backward-compatible `llm_call`, `tool_executed`, `artifact_offloaded`, and `artifact_excavated` events into `task_events`. `CampaignMetricsAnalyzer` opens SQLite strictly read-only (`?mode=ro`, `PRAGMA query_only=ON`, bypassing the 500-row CRUD cap) to compute linear-interpolation `p95` tokens, task outcome rates, cross-task `repeated_vector_rate`, artifact savings/excavations, cold-resume integrity, and per-role/phase costs.

---

## SQLite Session Fact Store (`FactStore`)

Blackwall adds a zero-dependency persistence layer in `pentestagent/store/sqlite_store.py` using Python stdlib `sqlite3`. It complements `loot/notes.json` without replacing `notes.json`, `token_tracker.py`, or `conversation_store.py`.

- **Concurrency & Windows safety:** Configures `PRAGMA busy_timeout=5000`, `journal_mode=WAL`, `foreign_keys=ON`, `BEGIN IMMEDIATE` write transactions, and explicit `conn.close()` on every operation.
- **Injection safety:** Uses 100% parameterized SQL statements.
- **DB path precedence:** `--facts-db` > `PENTESTAGENT_FACTS_DB` > `loot/facts.db`. Automatically propagated to `spawn_mcp_agent` children and external STDIO MCP servers via `MCPManager`.
- **Automatic redaction:** `sanitize_secret_ref()` redacts raw secrets (private keys, JWTs, `sk-*`, `ghp_*`, `AKIA*`, NTLM `LM:NT` pairs, long hex strings) at write time and again at report render time.

### Schema (`schema_meta` v1)

| Table | Key Columns & Constraints | Purpose |
| :--- | :--- | :--- |
| **`schema_meta`** | `key PRIMARY KEY`, `value`, `updated_at` | Tracks schema version (`"1"`) |
| **`hosts`** | `id`, `ip_or_host UNIQUE`, `os`, `scope_tag`, `discovered_at` | Discovered targets per session |
| **`services`** | `id`, `host_id FK CASCADE`, `port (1..65535)`, `proto`, `service`, `version`, `banner`, `UNIQUE(host_id, port, proto)` | Exposed network services |
| **`credentials`** | `id`, `username`, `secret_type`, `secret_ref_or_redacted`, `source`, `valid`, `discovered_at` | Redacted references only (`password`, `ntlm`, `kerberos`, `token`, `key`) |
| **`findings`** | `id`, `external_ref` (partial unique index), `title`, `severity`, `target`, `status`, `verified`, `evidence_cmd`, `evidence_output`, `source_tool`, `created_at` | Findings linked to tools such as `ad-guardian` |

### Deterministic Report Separation

`pentestagent/store/report.py` and `pentestagent/interface/cli.py` enforce deterministic formatting and render-time invariants for both CLI `--report` and TUI `/report`:

- **Executive-first ordering & heading normalization:** `## Executive Summary` and `## Engagement Details` lead the report (with Markdown headings inside summaries demoted to `###`/`####` outside code fences), followed by structured facts and a collapsible `## Technical Command Appendix` (`<details>`, 8,000-char per-command cap, internal workflow tools filtered out, `[agent-N]` prefixes in Crew mode).
- **`## Verified Findings`:** Includes only rows where `verified=True` **and** at least one of `evidence_cmd` or `evidence_output` is non-empty, opens with a severity breakdown summary line (`Critical · High · Medium · Low · Info`), keeps actionable findings expanded, and groups `[INFO]` items inside a collapsible `<details><summary>Informational Findings (N)</summary>` block.
- **`## Unverified Findings / Hypotheses`:** Holds all remaining findings; rows flagged `verified=True` without evidence are explicitly demoted.
- **`## Discovered Hosts & Services`:** Hosts are naturally sorted by IPv4/IPv6 address ahead of plain hostnames, and `in_scope` tags are normalized to `in-scope`.

---

## Known Limitations

These items are documented directly from static inspection of the current codebase:

- **`Dockerfile` vs CI Python version:** `Dockerfile` builds from `python:3.14-slim`, whereas `pyproject.toml` classifiers and `.github/workflows/tests.yml` validate Python `3.10–3.12`.
- **Deferred `pickle.load()` in RAG:** `pentestagent/knowledge/rag.py` still calls `pickle.load()` inside `load_index()` when loading workspace indexes (pre-existing upstream `HIGH-4`, intentionally deferred to a dedicated branch).
- **Unimplemented `MCPManager.set_enabled`:** `pentestagent mcp enable` and `pentestagent mcp disable` in `pentestagent/interface/main.py` call `manager.set_enabled(...)`, which does not exist on `MCPManager` (pre-existing upstream bug).
- **Package version vs release tag:** `pyproject.toml` retains upstream metadata (`name = "pentestagent"`, `version = "0.2.0"`), while Blackwall releases are tagged `v0.1.2-blackwall-hardened` (plus unreleased fixes).
- **Remaining live validation:** Docker daemon execution, live `ad-guardian` engine runs, interactive TUI `rewind`/`fork`, and authenticated MCP HTTP/SSE clients are pending manual verification — see [Live Validation Checklist](testing-and-verification.md#live-validation-checklist).

<details>
<summary>Full Module Layout (pentestagent/ & mcp_servers/)</summary>

```text
pentestagent/
├── __init__.py
├── __main__.py
├── agents/
│   ├── base_agent.py        # Core loop, reasoning_content, scope gate, budget cutoff
│   ├── state.py             # AgentState and AgentStateManager
│   ├── pa_agent/            # Single-agent implementation
│   ├── crew/                # CrewOrchestrator, WorkerPool, models
│   └── prompts/             # System prompt modules
├── config/
│   ├── constants.py         # Defaults, env loaders, iteration limits
│   └── settings.py          # Settings singleton (get_settings())
├── interface/
│   ├── main.py              # argparse CLI entry point
│   ├── cli.py               # Headless runner and executive-first Markdown report writer
│   ├── debug_log.py         # Beta redacted JSONL session trace (--debug / --debug-log)
│   ├── initializer.py       # Shared component bootstrap (TUI + MCP server)
│   ├── tui.py               # Textual UI with rewind/fork and /report
│   ├── notifier.py          # Event bus
│   └── utils.py             # Shared UI helpers
├── knowledge/
│   ├── graph.py             # ShadowGraph (Crew strategic context)
│   ├── indexer.py           # Knowledge source indexer
│   ├── rag.py               # FAISS retrieval (note: pickle.load deferred)
│   └── embeddings.py        # Local/OpenAI embedding helpers
├── llm/
│   ├── budget.py            # BudgetCircuitBreaker, NanoGPT rates, cross-process ledger
│   ├── config.py            # ModelConfig
│   ├── llm.py               # LiteLLM wrapper, streaming usage, reasoning_content
│   ├── memory.py            # ConversationMemory with cached summaries & offline fallback
│   └── utils.py             # Token counting helpers
├── mcp/
│   ├── manager.py           # MCPManager (propagates PENTESTAGENT_FACTS_DB)
│   ├── transport.py         # StdioTransport with LimitOverrunError/ValueError guards
│   ├── mcp_rag_optimizer.py # Optional/lazy optimizer (auto-disabled <= 40 tools)
│   ├── tools.py             # MCP tool wrappers
│   ├── stdio_adapter.py     # STDIO server adapter
│   ├── example_adapter.py   # SSE adapter example
│   └── server/              # MCPRouter, mcp_tools, stdio & streamable HTTP transports
├── playbooks/
│   ├── __init__.py          # Dynamic playbook discovery
│   ├── base_playbook.py     # BasePlaybook and Phase dataclasses
│   ├── thp3_recon.py        # Red Team Reconnaissance (crew)
│   ├── thp3_network.py      # Network Compromise & Lateral Movement (crew)
│   ├── thp3_web.py          # Web Application Exploitation (crew)
│   └── ad_guardian_audit.py # Read-only AD audit playbook (agent, max_loops=40)
├── runtime/
│   ├── docker_runtime.py    # Hardened default DockerRuntime
│   ├── runtime.py           # Opt-in shell-free LocalRuntime
│   └── tool_server.py       # Loopback-default ToolServer
├── store/
│   ├── sqlite_store.py      # Stdlib SQLite WAL FactStore & secret redaction
│   └── report.py            # Verified vs Unverified Markdown renderer
├── tools/
│   ├── loader.py            # Dynamic tool discovery
│   ├── registry.py          # Tool & ToolSchema registration
│   ├── executor.py          # Scope-checked tool execution
│   ├── mcp_agent.py         # spawn_mcp_agent (propagates ledger & facts DB)
│   ├── token_tracker.py     # Token usage diagnostics
│   ├── terminal/            # Command execution tool
│   ├── browser/             # Playwright browser tool
│   ├── web_search/          # Tavily web search tool
│   ├── notes/               # loot/notes.json persistence & save_system_note
│   ├── facts/               # record_fact & query_facts SQLite tools
│   └── finish/              # Completion & plan tracking tool
└── workspaces/
    ├── manager.py           # Workspace lifecycle & target storage
    ├── utils.py             # Export/import & knowledge resolution
    └── validation.py        # Fail-closed scope gate & EXEMPT_LOCAL_TOOLS

mcp_servers/
├── __init__.py
└── ad_guardian_mcp.py       # Read-only AD-Guardian STDIO JSON-RPC 2.0 server

orchestrator/
├── __init__.py              # Public re-exports across Phases 1-6
├── contracts.py             # Strict immutable Pydantic v2 contracts & enums
├── db.py                    # SQLite WAL Blackboard (SCHEMA_VERSION = 1)
├── state_machine.py         # Iterative DAG check, transition matrix, crash recovery
├── artifacts.py             # ArtifactMiddleware, ArtifactStore, grep/read tools
├── stuck_breaker.py         # Deterministic call/error normalizers & loop breaker
├── worker.py                # Isolated EphemeralWorker & dual budget guards
├── snapshot.py              # Offline deterministic token-bounded SnapshotBuilder
├── strategist.py            # Tool-less JSON Strategist & atomic DAG persistence
├── runner.py                # Cold-resumable CampaignRunner & event emission
├── profiles.py              # 8 fail-closed tool profiles & worker factory
├── campaign_cli.py          # campaign run/resume/status/inspect/report CLI
├── tui_state.py             # Decoupled CampaignUIState & Rich renderers
└── metrics.py               # Read-only CampaignMetricsAnalyzer & md/json exporters
```

</details>
