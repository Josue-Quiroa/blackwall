# Blackwall

**Hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent)** for scoped AI-assisted penetration testing and read-only Active Directory posture auditing.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/) [![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE.txt) [![Release](https://img.shields.io/badge/Release-v0.1.1--blackwall--hardened-orange.svg)](https://github.com/Josue-Quiroa/blackwall/releases/tag/v0.1.1-blackwall-hardened) [![MCP](https://img.shields.io/badge/MCP-Compatible-purple.svg)](https://github.com/Josue-Quiroa/blackwall)

Blackwall preserves the core agent/crew/TUI architecture of upstream PentestAgent while adding defense-in-depth runtime isolation, hard pay-as-you-go (PAYG) budget controls, a structured SQLite session fact store, and a read-only `ad-guardian` STDIO MCP integration.

> **Upstream attribution:** Originally based on [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent) (MIT License). See [CHANGELOG.md](CHANGELOG.md) for all Blackwall hardening milestones.

---

## Security Hardening & Runtime Isolation

- **`DockerRuntime` by default:** Runs tool execution inside a hardened container (`cap_drop=["ALL"]`, `cap_add=[]` unless VPN is configured, `security_opt=["no-new-privileges:true"]`, `pids_limit=256`, shell-free `argv` execution including `copy_to_container()` via `PurePosixPath` + `_exec_argv(["mkdir", "-p", "--", dir_path])`).
- **Explicit `--unsafe-local` opt-in:** `LocalRuntime` removes shell execution (`create_subprocess_exec` + safe argv parsing, native `cwd`) and blocks `execute_command()`, `browser_action()`, and `proxy_action()` fail-closed unless `--unsafe-local` / `allow_unsafe_local=True` / `PENTESTAGENT_UNSAFE_LOCAL=1` is set (warns once).
- **Hardened `docker-compose.yml`:** `pentestagent-kali` and `pentestagent-kali-arm64` drop `privileged: true` and `SYS_ADMIN`, applying `cap_drop: [ALL]`, `cap_add: [NET_RAW, NET_ADMIN]`, and `security_opt: ["no-new-privileges:true"]`.
- **Crew `WorkerPool` isolation:** Reuses the configured parent `runtime` (no hardcoded `LocalRuntime()` fallback and no premature parent runtime teardown) and propagates the active `scope` to workers.
- **Fail-closed scope gate:** Enforced across `BaseAgent`, `ToolExecutor`, `spawn_child_agent`, and `mcp_tools`. Only strictly local session tools are exempt (`EXEMPT_LOCAL_TOOLS = frozenset({"finish", "notes", "record_fact", "query_facts"})`). No `adg_*`, network, or shell tools are exempt.
- **Authenticated MCP HTTP/SSE server:** `stdio` and `127.0.0.1` loopback bind by default; HTTP/SSE enforces `PENTESTAGENT_MCP_TOKEN >= 32` chars (`hmac.compare_digest`), loopback `Origin` validation (403, rejects `null`), and issued `active_sessions` (400/404). `ToolServer` defaults to `127.0.0.1`.

## PAYG Cost Controls & Budget Circuit Breaker

- **Hard limits (CLI > env):** `--max-cost-usd` (`MAX_COST_USD`), `--max-steps` (`MAX_STEPS`), `--pricing-file` (`PENTESTAGENT_PRICING_FILE`), and `--budget-ledger` (`PENTESTAGENT_BUDGET_LEDGER`), with fail-closed validation on invalid/non-positive/non-finite inputs.
- **Built-in NanoGPT pricing:** 9 built-in NanoGPT rates matched case-insensitively with or without the `openai/` prefix, plus glob overrides via `PENTESTAGENT_MODEL_PRICING_JSON` or `PENTESTAGENT_PRICING_FILE`.
- **Pre-call `unpriced_model` abort:** Blocks unpriced models before issuing LLM requests when `MAX_COST_USD` is active, with zero extra retries or summaries.
- **Streaming usage accounting:** `generate_stream()` requests `stream_options={"include_usage": True}` for non-Anthropic providers (retrying once without it if rejected), captures real `usage` chunks cleanly (including `choices=[]`), and falls back to offline `ConversationMemory.get_total_tokens()` estimation when providers omit usage.
- **Fail-closed cross-process ledger:** Thread- and OS-locked (`msvcrt` / `fcntl`) atomic `os.replace()` JSON ledger shared across parent and child agents. Existing unreadable or corrupted ledgers raise `BudgetExceededError(limit_type="ledger_corrupted")` without resetting cumulative spend or overwriting the file.
- **Subagent safety & clean stops:** Child limits are clamped to remaining parent budget, reconciliation is deduplicated via `record_id`, traces/ledger/checkpoint notes use an allowlist with zero secret leakage, and `save_system_note()` records `budget_circuit_breaker_stop` before exiting cleanly.
- **Optional MCP RAG optimizer:** Automatically disabled when `<= 40` tools or unconfigured, lazy at startup, with deterministic keyword fallback at runtime.

## Structured SQLite Session Fact Store (`FactStore`)

- **Engine:** Stdlib `sqlite3` (`pentestagent/store/sqlite_store.py`) with `WAL`, `busy_timeout=5000`, `foreign_keys=ON`, `BEGIN IMMEDIATE` write transactions, explicit `conn.close()` for Windows safety, and 100% parameterized SQL.
- **Schema (`schema_meta` v1):** `hosts`, `services` (FK cascade), `credentials`, and `findings` (with partial unique index on `external_ref`).
- **Built-in local tools:** `record_fact` and `query_facts` (`pentestagent/tools/facts/`).
- **DB propagation:** Precedence `--facts-db` > `PENTESTAGENT_FACTS_DB` > `loot/facts.db`, automatically propagated to `spawn_mcp_agent` children and STDIO MCP servers (`MCPManager._connect_server()`).
- **Credential redaction & reports:** Automatic `sanitize_secret_ref()` redaction on credential writes, error paths, and renders. Both CLI `--report` and TUI `/report` strictly separate `## Verified Findings` (`verified=True` plus non-empty `evidence_cmd` or `evidence_output`) from `## Unverified Findings / Hypotheses`.

## Read-Only `ad-guardian` STDIO MCP & AD Playbook

- **Portable entry point:** `blackwall-ad-guardian-mcp` (`mcp_servers.ad_guardian_mcp:main`), packaged with `hatchling` alongside `pentestagent` with zero extra runtime dependencies.
- **5 bounded tools (none in `EXEMPT_LOCAL_TOOLS`):** `adg_run_audit`, `adg_list_findings`, `adg_get_finding`, `adg_suggest_remediation`, and `adg_attach_poc`.
- **Parity & integrity:** Schema v1.0.0 parity for rules `AD-001`..`AD-008`, strict `target` allowlist (anti-parameter injection), `subprocess.run(..., shell=False, timeout=...)`, and fail-closed `manifest.sha256` + `hmac.compare_digest` SHA-256 verification with containment/symlink checks.
- **Human-in-the-loop (HITL) remediation:** Never executes PowerShell scripts (`execution_performed: False`, `requires_human_review: True`). Enforces a 512 KB serialized JSON-RPC wire cap on remediation script pairs (omitting script bodies with `truncated_for_size: True` when exceeded) and wraps `asyncio.LimitOverrunError`/`ValueError` cleanly in `StdioTransport.send()`.
- **Canonical PoC promotion:** `adg_attach_poc` stores/promotes findings in the shared SQLite `FactStore` under `external_ref = adg:<domain_sid>:<rule_id>[:<object_id>]`.
- **Example config & playbook:** See [mcp_examples/stdio/ad-guardian/mcp_servers.json](mcp_examples/stdio/ad-guardian/mcp_servers.json) and run with `--playbook ad_guardian_audit` (use `--no-mcp` to skip connecting configured MCP servers).

```json
{
  "mcpServers": {
    "ad-guardian": {
      "command": "blackwall-ad-guardian-mcp",
      "args": [],
      "env": {
        "AD_GUARDIAN_ROOT": "/path/to/ad-guardian"
      }
    }
  }
}
```

## Quick Start

### Install

```bash
git clone https://github.com/Josue-Quiroa/blackwall.git
cd blackwall

python -m venv .venv
.\.venv\Scripts\Activate.ps1   # Windows
source .venv/bin/activate      # Linux/macOS

pip install -e ".[dev]"
```

### Configure

Copy `.env.example` to `.env` and set your provider credentials and optional guardrails:

```bash
OPENAI_API_KEY=your-key
OPENAI_API_BASE=https://relay.example/v1   # optional OpenAI-compatible relay
PENTESTAGENT_MODEL=openai/z-ai/glm-5.3-flash-cybersecurity
MAX_COST_USD=1.00
MAX_STEPS=40
```

### Run CLI, TUI & MCP Server

```bash
# TUI (DockerRuntime default)
pentestagent -t 10.10.0.10

# Non-interactive run with budget, SQLite facts DB, and report
pentestagent run -t 10.10.0.10 \
  --max-cost-usd 1.00 --max-steps 40 \
  --facts-db ./loot/facts.db --report auto \
  "Enumerate and verify exposed services"

# Read-only Active Directory playbook via ad-guardian MCP
pentestagent run -t dc01.corp.local --playbook ad_guardian_audit \
  --facts-db ./loot/facts.db --report auto

# Explicit unsafe local opt-in (trusted targets only)
pentestagent run -t 127.0.0.1 --unsafe-local --no-mcp "Check local service"

# Authenticated MCP HTTP/SSE server (loopback bind + >=32-char token)
PENTESTAGENT_MCP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" \
pentestagent mcp_server --type sse --host 127.0.0.1 --port 8080 --docker
```

### Docker Compose

```bash
docker compose build
docker compose run --rm pentestagent

# Hardened Kali profile (no privileged mode, no SYS_ADMIN)
docker compose --profile kali build
docker compose --profile kali run --rm pentestagent-kali
```

### Offline Verification Suite

```bash
pytest tests/ --tb=short -q
ruff check pentestagent/ mcp_servers/
```

## Project Structure

```text
pentestagent/
  agents/         # Base agent, crew orchestrator, hardened WorkerPool
  config/         # Settings and constants
  interface/      # TUI and CLI (--unsafe-local, --max-cost-usd, --facts-db, --no-mcp)
  knowledge/      # RAG system and shadow graph
  llm/            # LiteLLM wrapper, PAYG BudgetCircuitBreaker, offline memory fallback
  mcp/            # MCP client, STDIO transport, authenticated HTTP/SSE server
  playbooks/      # Built-in playbooks including ad_guardian_audit
  runtime/        # Hardened DockerRuntime default and opt-in LocalRuntime
  store/          # SQLite WAL FactStore and Verified/Unverified Markdown reporter
  tools/          # Built-in tools (terminal, notes, facts, spawn_mcp_agent)
mcp_servers/
  ad_guardian_mcp.py   # Read-only ad-guardian STDIO MCP server (blackwall-ad-guardian-mcp)
mcp_examples/
  stdio/ad-guardian/   # Portable STDIO mcp_servers.json example
```

## Legal

Only use against systems you have explicit authorization to test. Unauthorized access is illegal.

## License

MIT — hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent).
