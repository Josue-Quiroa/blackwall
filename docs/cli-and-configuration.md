# CLI & Configuration Reference

[← Back to README](../README.md) · [Architecture](architecture.md) · [PAYG Budget](payg-budget.md) · [ad-guardian MCP](ad-guardian-mcp.md)

All commands, flags, defaults, and environment variables below are taken directly from `pyproject.toml`, `pentestagent/interface/main.py`, `pentestagent/config/`, `docker-compose.yml`, and `.env.example`.

> [!NOTE]
> CLI flags and environment behavior reflect the current codebase (`v0.1.2-blackwall-hardened` plus unreleased live-lab fixes and `orchestrator/` Phases 1–6). Live NanoGPT + VMware AD lab runs have exercised `run`, `--targets-file`, `--mode crew`, `FactStore`, and `BudgetCircuitBreaker`; Docker daemon, live `ad-guardian` engine, SSE, and live `pentestagent campaign` lab runs remain pending — see [Live Validation Checklist](testing-and-verification.md#live-validation-checklist) and [Orchestrator Lab Validation](orchestrator-lab-validation.md).

---

## Console Entry Points

Defined under `[project.scripts]` in `pyproject.toml`:

| Command | Module Target | Purpose |
| :--- | :--- | :--- |
| **`pentestagent`** | `pentestagent.interface.main:main` | Main CLI; launches the TUI with `use_docker=True` when invoked with no subcommand |
| **`blackwall-ad-guardian-mcp`** | `mcp_servers.ad_guardian_mcp:main` | Packaged STDIO JSON-RPC 2.0 server for read-only Active Directory auditing |

---

## Subcommands & Flags

### Shared Runtime Flags (`tui` and `run`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-t`, `--target` | `None` | Target IP, hostname, or URL (required for `run`) |
| `-m`, `--model` | `PENTESTAGENT_MODEL` | LiteLLM model identifier |
| `-d`, `--docker` | Default mode | Run tools inside Docker (cannot be combined with `--unsafe-local`) |
| `--unsafe-local` | `False` | Disable Docker isolation and allow host execution (warns and requires explicit opt-in) |
| `-p`, `--playbook` | `None` | Playbook name (`thp3_recon`, `thp3_network`, `thp3_web`, `ad_guardian_audit`) |
| `--max-cost-usd` | `None` | Hard session cost cap in USD (overrides `MAX_COST_USD`) |
| `--max-steps` | `None` | Hard maximum LLM generation steps (overrides `MAX_STEPS`) |
| `--pricing-file` | `None` | Path to JSON pricing override file (overrides `PENTESTAGENT_PRICING_FILE`) |
| `--facts-db` | `None` | Path to SQLite `FactStore` DB (overrides `PENTESTAGENT_FACTS_DB`) |
| `--debug` | `False` | Enable beta diagnostic JSONL trace under `loot/debug/` (secrets redacted) |
| `--debug-log` | `None` | Write beta diagnostic JSONL trace to a specific path (overrides `PENTESTAGENT_DEBUG_LOG`) |

### `run` Specific Flags

| Flag / Arg | Default | Description |
| :--- | :--- | :--- |
| `task` (positional) | `[]` | Task prompt (required unless `--playbook` is passed) |
| `--mode` | `agent` (or playbook mode) | Execution mode: `agent` (single-agent) or `crew` (multi-agent orchestrator with full-scope injection and live worker telemetry) |
| `--targets-file` | `None` | Path to UTF-8 file of in-scope IPs/CIDRs/hostnames (one per line; `#` comments ignored) |
| `--scope` | `None` | Additional in-scope targets/CIDRs (repeat flag or comma-separated) |
| `-r`, `--report` | `None` | Generate executive-first Markdown report; omit value for `auto` (`loot/reports/<target>_<timestamp>.md`) |
| `--max-loops` | `30` (`50` for `crew`) | Maximum real LLM loop iterations (`AGENT_MAX_ITERATIONS` / `ORCHESTRATOR_MAX_ITERATIONS`; overridden by playbook `max_loops` if set) |
| `--no-mcp` | `False` | Skip connecting external servers configured in `mcp_servers.json` |

### `mcp_server` Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--type` | `stdio` | Transport: `stdio` or `sse` |
| `--host` | `127.0.0.1` | SSE bind host (enforced loopback-only) |
| `--port` | `8080` | SSE bind port |
| `--target` | `None` | Primary target (IP / hostname) |
| `--scope` | `[]` | In-scope targets or CIDRs (space-separated) |
| `--model` | `None` | Overrides `PENTESTAGENT_MODEL` |
| `--docker` | Default mode | Use `DockerRuntime` |
| `--unsafe-local` | `False` | Disable Docker isolation |
| `--no-rag` | `False` | Skip RAG initialization |
| `--no-mcp` | `False` | Skip external MCP connections |
| `--tui` | `False` | Launch TUI observation panel alongside MCP server |
| `--mcp-fifo-in` | `None` | Named FIFO path for incoming MCP requests (required for `--type stdio --tui`) |
| `--mcp-fifo-out` | `None` | Named FIFO path for outgoing MCP responses (required for `--type stdio --tui`) |
| `--max-cost-usd` | `None` | Hard USD cap (overrides `MAX_COST_USD`) |
| `--max-steps` | `None` | Hard LLM step cap (overrides `MAX_STEPS`) |
| `--pricing-file` | `None` | JSON pricing table path |
| `--budget-ledger` | `None` | Shared JSON ledger path (parent-to-child propagation) |
| `--facts-db` | `None` | Shared SQLite `FactStore` path (overrides `PENTESTAGENT_FACTS_DB`) |

### Management Subcommands

| Command | Arguments | Notes |
| :--- | :--- | :--- |
| **`tools list`** | `[--include-mcp]` | Lists registered built-in tools (and optionally MCP daemon/server tools) |
| **`tools info`** | `<name>` | Prints tool category, description, and schema parameters |
| **`tools env`** | — | Detects local CLI binaries available in the environment |
| **`tools call`** | `<server> <tool> [--json <str>]` | Calls an MCP tool via daemon socket or temporary connection |
| **`mcp list`** | — | Lists configured servers in `mcp_servers.json` |
| **`mcp status`** | — | Shows MCP daemon or configured server status |
| **`mcp add`** | `<name> <command> [args...] [--description]` | Adds a STDIO server entry |
| **`mcp remove`** | `<name>` | Removes a server entry |
| **`mcp test`** | `<name>` | Connects to a server and prints its discovered tools |
| **`mcp connect`** | `[name\|all] [--detach]` | Keeps connections alive (`--detach` is POSIX double-fork) |
| **`mcp disconnect`** | `[name\|all]` | Stops daemon via PID file or disconnects in-process |
| **`mcp enable` / `disable`** | `<name>` | Known upstream bug: calls missing `MCPManager.set_enabled(...)` |
| **`workspace`** | `[<name>\|list\|info\|note\|clear\|export\|import]` | Creates/activates, inspects, notes, clears, exports, or imports workspaces |
| **`target`** | `[-f/--file <path>] [values...]` | Lists or adds IP/CIDR/hostname scope targets for the active workspace |

### `campaign` Subcommands (`orchestrator/campaign_cli.py`)

Multi-phase orchestrated campaigns share the `FactStore` SQLite DB by default (unless `--db` / `--facts-db` is supplied) without altering legacy `pentestagent run` behavior.

| Subcommand | Key Flags / Arguments | Purpose |
| :--- | :--- | :--- |
| **`campaign run`** | `-t/--target`, `--scope` (repeatable/CSV), `--targets-file`, `--max-cost` / `--max-cost-usd` (required `> 0`), `--max-steps` (required `>= 1`), `--name`, `--objective`, `-m/--model`, `-d/--docker`, `--unsafe-local`, `--db` / `--facts-db`, `--workspace-dir`, `--no-mcp`, `--max-planner-cycles` (default `20`), `--pricing-file` | Create and run a new orchestrated campaign |
| **`campaign resume`** | `<campaign_id>`, `-m/--model`, `-d/--docker`, `--unsafe-local`, `--db` / `--facts-db`, `--workspace-dir`, `--no-mcp`, `--max-planner-cycles` (default `20`), `--pricing-file` | Reconcile interrupted tasks and resume in cold start |
| **`campaign status`** | `<campaign_id>`, `--db` / `--facts-db` | Read-only status, queue breakdown, budget usage, and last activity |
| **`campaign inspect`** | `<campaign_id>`, `--failed-attempts`, `--artifacts`, `--task <task_id>`, `--limit <N>` (default `50`), `--db` / `--facts-db`, `--workspace-dir` | Read-only inspection of tasks, negative memory, and artifacts (relative paths only) |
| **`campaign report`** | `<campaign_id>`, `-f/--format {md,json}` (default `md`), `-o/--output <path>`, `--db` / `--facts-db` | Export read-only `CampaignBenchmarkReport` (ANSI-free JSON compatible with PowerShell `ConvertFrom-Json`) |

Deterministic exit codes for `campaign`: `0` (`completed`), `1` (`failed` / `budget_exceeded`), `2` (invalid arguments / missing DB or campaign / invalid scope), `130` (`paused` on `Ctrl+C`).

Canonical fail-closed tool profiles (`orchestrator/profiles.py`): `recon`, `enum`, `web`, `ad`, `exploit`, `privesc`, `lateral`, `verify`. Every profile includes core tools (`record_fact`, `query_facts`, `grep_artifact`, `read_artifact_lines`) and excludes `finish`, `notes`, `spawn_mcp_agent`, `despawn_mcp_agent`, disabled tools, and non-AD MCP servers. `ad` and `verify` include allowlisted `ad-guardian` MCP tools and degrade cleanly when disconnected.

---

## Built-In Playbooks & Tools

### Playbooks (`pentestagent/playbooks/`)

| Name | Mode | Phases | Source |
| :--- | :--- | :--- | :--- |
| **`thp3_recon`** | `crew` | Passive Reconnaissance, Active Reconnaissance | `thp3_recon.py` |
| **`thp3_network`** | `crew` | Initial Access, Enumeration & Privilege Escalation, Lateral Movement & Objectives | `thp3_network.py` |
| **`thp3_web`** | `crew` | Discovery, Exploitation | `thp3_web.py` |
| **`ad_guardian_audit`** | `agent` (`max_loops=40`) | Deterministic Ingestion, Prioritization & Fact Correlation, Scoped Exposure Validation, Evidence Persistence, HITL Remediation & Rollback Review | `ad_guardian_audit.py` |

### Built-In Tools (`pentestagent/tools/`)

| Tool Directory / Name | Scope Gate | Purpose |
| :--- | :--- | :--- |
| **`terminal`** | Checked | Runs commands in `DockerRuntime` (or opt-in shell-free `LocalRuntime`) |
| **`browser`** | Checked | Playwright browser automation (gated by `--unsafe-local` in `LocalRuntime`) |
| **`web_search`** | Checked | Tavily web search (requires `TAVILY_API_KEY`) |
| **`spawn_mcp_agent`** | Checked | Spawns child PentestAgent MCP server over STDIO with propagated ledger and facts DB |
| **`notes`** | Exempt | Saves findings/system notes to `loot/notes.json` |
| **`record_fact`** | Exempt | Upserts `host` (with optional `services=[...]`), `service`, redacted `credential`, `finding`, or `entity="batch"` (max 50 records) in SQLite `FactStore` |
| **`query_facts`** | Exempt | Queries the local SQLite `FactStore` |
| **`finish`** | Exempt | Tracks per-task plan steps (`step_id`, `step_ids`, `complete_all=true`) using `ContextVar`-isolated `ACTIVE_TASK_PLAN` and signals task completion |
| **`grep_artifact`** | Exempt | Isolated orchestrator tool (`orchestrator/artifacts.py`) searching offloaded artifacts by confined `artifact_id` with regex/fixed-string bounds |
| **`read_artifact_lines`** | Exempt | Isolated orchestrator tool (`orchestrator/artifacts.py`) reading numbered line slices (max 120 lines/call) from offloaded artifacts |

---

## Interactive TUI Commands

| Command / Control | Description |
| :--- | :--- |
| **`/assist <task>`** | Single-shot instruction with tool execution |
| **`/agent <task>`** | Autonomous single-agent loop |
| **`/crew <task>`** | Multi-agent orchestrator and worker pool |
| **`/campaign run <objective>`** | Start an orchestrated multi-phase campaign with live status panel |
| **`/campaign resume <campaign_id>`** | Resume a paused or interrupted campaign |
| **`/campaign status [campaign_id]`** | Display current campaign queue and dual budget state |
| **`/interact <task>`** | Guided interactive chat |
| **`/target <host>`** | Set target scope |
| **`/tools`** | List available tools |
| **`/notes`** | Display saved findings from `loot/notes.json` |
| **`/report`** | Generate Markdown report (separates Verified vs Unverified SQLite facts) |
| **`/mcp list/add`** | Manage MCP servers |
| **`Esc`** | Stop running agent |
| **`rewind` / `>> fork`** | Inline message buttons to truncate history or snapshot via `ConversationStore` before branching |

---

## Environment Variables

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| **`PENTESTAGENT_MODEL`** | Required (no fallback) | LiteLLM model string (e.g., `gpt-5`, `claude-sonnet-4-20250514`, `openai/...`) |
| **`OPENAI_API_KEY`** | — | OpenAI or OpenAI-compatible relay key |
| **`ANTHROPIC_API_KEY`** | — | Anthropic API key |
| **`GEMINI_API_KEY`** | — | Google Gemini API key |
| **`OPENAI_API_BASE`** / **`OPENAI_BASE_URL`** | `None` | Custom OpenAI-compatible base URL (trailing slash stripped) |
| **`ANTHROPIC_API_BASE`** | `None` | Custom Anthropic-compatible host root |
| **`TAVILY_API_KEY`** | — | Enables `web_search` tool |
| **`OLLAMA_BASE_URL`** | — | Endpoint for `ollama/...` models |
| **`PENTESTAGENT_EMBEDDINGS`** | Auto | `openai` or `local` (sentence-transformers) |
| **`MAX_COST_USD`** | `None` | Hard PAYG session USD limit |
| **`MAX_STEPS`** | `None` | Hard PAYG LLM generation step limit |
| **`PENTESTAGENT_PRICING_FILE`** | `None` | Path to JSON pricing override file |
| **`PENTESTAGENT_MODEL_PRICING_JSON`** | `None` | Inline JSON glob pricing override map |
| **`PENTESTAGENT_BUDGET_LEDGER`** | `None` | Shared JSON budget ledger path |
| **`PENTESTAGENT_FACTS_DB`** | `loot/facts.db` | SQLite session `FactStore` path |
| **`PENTESTAGENT_UNSAFE_LOCAL`** | Unset | Set to `1` to opt into `LocalRuntime` on host |
| **`PENTESTAGENT_MCP_TOKEN`** | Required for SSE | Bearer token (`>= 32` chars after stripping) for `mcp_server --type sse` |
| **`PENTESTAGENT_AGENT_MAX_ITERATIONS`** | `30` | Default max loops for single-agent mode |
| **`PENTESTAGENT_ORCHESTRATOR_MAX_ITERATIONS`** | `50` | Default max loops for Crew orchestrator |
| **`PENTESTAGENT_DEBUG`** | `false` | Enables verbose console/LiteLLM debug logging |
| **`PENTESTAGENT_DEBUG_LOG`** | `None` | Explicit path for the beta redacted JSONL session trace (overridden by `--debug-log`) |
| **`INPUT_COST_PER_MILLION`** / **`OUTPUT_COST_PER_MILLION`** / **`COST_PER_MILLION`** / **`DAILY_TOKEN_LIMIT`** | — | Soft diagnostics displayed in `/token` panel |
| **`AD_GUARDIAN_ROOT`** | — | Root path to `ad-guardian` checkout for `blackwall-ad-guardian-mcp` |

<details>
<summary>Full .env.example Reference</summary>

```env
PENTESTAGENT_MODEL=gpt-5
ANTHROPIC_API_KEY=
OPENAI_API_KEY=
GEMINI_API_KEY=

# Optional relays
# OPENAI_API_BASE=https://relay.example/v1
# ANTHROPIC_API_BASE=https://relay.example
# OLLAMA_BASE_URL=http://127.0.0.1:11434

# Optional tools & embeddings
TAVILY_API_KEY=
# PENTESTAGENT_EMBEDDINGS=local

# Soft /token diagnostics
# INPUT_COST_PER_MILLION=3.00
# OUTPUT_COST_PER_MILLION=15.00
# COST_PER_MILLION=14.00
# DAILY_TOKEN_LIMIT=1000000

# Hard PAYG budget circuit breaker
# MAX_COST_USD=2.50
# MAX_STEPS=40
# PENTESTAGENT_PRICING_FILE=pricing.json
# PENTESTAGENT_MODEL_PRICING_JSON={"openai/z-ai/glm-5.3-*":{"input":0.15,"output":0.50}}

# SQLite Session Fact Store
# PENTESTAGENT_FACTS_DB=loot/facts.db

# Agent limits
# PENTESTAGENT_AGENT_MAX_ITERATIONS=30
# PENTESTAGENT_ORCHESTRATOR_MAX_ITERATIONS=50

# MCP HTTP/SSE auth (loopback only, >= 32 chars)
# PENTESTAGENT_MCP_TOKEN=

# Debug logging
# PENTESTAGENT_DEBUG=false
```

</details>

---

## Docker Compose Profiles

`docker-compose.yml` defines three services mounting `./loot:/app/loot` on the `pentestagent-net` bridge network:

| Service | Profile | Dockerfile | Hardening / Notes |
| :--- | :--- | :--- | :--- |
| **`pentestagent`** | Default | `Dockerfile` (`python:3.14-slim`) | Non-root user `pentestagent`, Playwright installed, port `8080` exposed |
| **`pentestagent-kali`** | `kali` | `Dockerfile.kali` (`kalilinux/kali-last-release`) | `cap_drop: [ALL]`, `cap_add: [NET_RAW, NET_ADMIN]`, `security_opt: ["no-new-privileges:true"]` |
| **`pentestagent-kali-arm64`** | `kali-arm64` | `Dockerfile.kali` | Same hardened capabilities as `pentestagent-kali` |

```bash
docker compose build
docker compose run --rm pentestagent

docker compose --profile kali build
docker compose --profile kali run --rm pentestagent-kali
```

Optional Kali runtime env vars in `docker-compose.yml`: `ENABLE_TOR` (`false`), `INIT_METASPLOIT` (`false`), and `EXPOSE_MSF_RPC` (`false`). Live Docker builds and runs are still pending manual verification.
