<div align="center">

# Blackwall

**Hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent) for scoped AI-assisted penetration testing and read-only Active Directory posture auditing.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg?style=flat-square)](https://www.python.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg?style=flat-square)](LICENSE.txt)
[![Release](https://img.shields.io/badge/Release-v0.1.2--blackwall--hardened-orange.svg?style=flat-square)](https://github.com/Josue-Quiroa/blackwall/releases/tag/v0.1.2-blackwall-hardened)
[![Status](https://img.shields.io/badge/Status-Beta%20%28Lab--Tested%29-yellow.svg?style=flat-square)](docs/testing-and-verification.md#live-validation-checklist)
[![Tests](https://img.shields.io/badge/Tests-1%2C720%20Offline%20Passing-brightgreen.svg?style=flat-square)](docs/testing-and-verification.md)
[![MCP](https://img.shields.io/badge/MCP-Compatible-purple.svg?style=flat-square)](docs/ad-guardian-mcp.md)

[Why Blackwall](#why-blackwall) · [Architecture](#architecture) · [Quick Start](#requirements--quick-start) · [Status](#capability--verification-status) · [Known Limitations](#known-limitations) · [Documentation](#documentation)

</div>

> [!WARNING]
> **Beta — partial live lab validation.** Security controls, budget accounting, SQLite persistence, the `ad-guardian` MCP integration, and the 6-phase multi-phase campaign orchestrator (`orchestrator/`) are verified by **1,720 offline passing tests** (`1,352` unit/security + `345` orchestrator at `96.67%` coverage + `23` integration) plus live NanoGPT + VMware NHA Active Directory lab runs using `--unsafe-local`. Live Docker daemon, live `ad-guardian` engine, authenticated MCP HTTP/SSE, and live `pentestagent campaign` lab validation remain pending — see the [Live Validation Checklist](docs/testing-and-verification.md#live-validation-checklist) and [Orchestrator Lab Validation](docs/orchestrator-lab-validation.md).

---

## Why Blackwall

Blackwall preserves the TUI, CLI, multi-agent Crew, and MCP architecture of upstream `GH05TCREW/pentestagent` while replacing permissive defaults with fail-closed guardrails.

| Area | Upstream Baseline | Blackwall Hardening & Additions |
| :--- | :--- | :--- |
| **Runtime Isolation** | Local execution and privileged Kali Compose profiles | **`DockerRuntime` by default** (`cap_drop=["ALL"]`, `no-new-privileges:true`, `pids_limit=256`); shell-free `LocalRuntime` blocked unless `--unsafe-local` |
| **Scope Enforcement** | Optional or partial target checks | **Fail-closed Scope Gate** across `BaseAgent`, `ToolExecutor`, `WorkerPool`, subagents, and MCP; only 6 local tools exempt (`finish`, `notes`, `record_fact`, `query_facts`, `grep_artifact`, `read_artifact_lines`) |
| **PAYG Cost Controls** | Soft token diagnostics only | **`BudgetCircuitBreaker`** (`--max-cost-usd`, `--max-steps`), 9 built-in NanoGPT rates, `unpriced_model` abort, streaming billing, fail-closed ledger |
| **Persistence & Reporting** | Flat JSON notes (`loot/notes.json`) | **SQLite `FactStore` (WAL)**, global `redact_secrets_in_text()`, executive-first Markdown reports with severity summary, collapsible `[INFO]`, natural IP sorting, and redacted `<details>` command appendix |
| **Multi-Agent Crew** | Shared mutable plan & silent workers | **`ContextVar`-isolated per-worker `TaskPlan`**, real-time redacted worker command/reasoning telemetry, full-scope prompt injection, `--mode crew` headless CLI, and `FactStore`-grounded synthesis |
| **Multi-Phase Orchestrator** | Single continuous context | **`orchestrator/` Blackboard SQLite WAL (`SCHEMA_VERSION = 1`)**: tool-less JSON `Strategist`, isolated `EphemeralWorker`, `ArtifactMiddleware` disk offloading + excavation tools, `StuckBreaker` + negative memory (`failed_attempts`), 8 fail-closed tool profiles, cold-resume reconciliation, and read-only `campaign report` benchmarks |
| **Beta Diagnostics** | Stdout noise only | **`--debug` / `--debug-log` JSONL session trace** (`loot/debug/*.jsonl`) capturing structured events, exceptions, and project logs with automatic secret redaction |
| **Active Directory Audit** | Blind LLM-driven enumeration | **`blackwall-ad-guardian-mcp`** STDIO server: 5 bounded read-only tools, `AD-001`..`AD-008` parity, SHA-256 verified HITL PowerShell scripts |
| **MCP HTTP/SSE Server** | Open bind defaults | **`stdio` default**; HTTP/SSE locked to `127.0.0.1`, `PENTESTAGENT_MCP_TOKEN >= 32` chars, loopback `Origin` check, issued `active_sessions` |

---

## Architecture

Every entrypoint enforces fail-closed runtime, scope, budget, and transport checks before invoking tools or external LLM APIs.

```mermaid
flowchart TD
    Entry["<b>Entrypoints</b><br/>pentestagent (TUI / run / campaign / mcp_server)"] --> Loop["<b>Execution Loop</b><br/>BaseAgent · CrewOrchestrator · CampaignRunner"]

    subgraph Guardrails
        Startup["<b>Startup Guards</b><br/>Docker default · Budget · SSE auth · FactStore"]
        Budget["<b>PAYG BudgetCircuitBreaker</b><br/>Pre/post-call · Cross-process ledger"]
        Scope["<b>Fail-Closed Scope Gate</b><br/>Exempt: finish, notes, record_fact, query_facts, grep_artifact, read_artifact_lines"]
    end

    Entry --> Startup
    Startup --> Loop
    Loop --> Budget
    Loop --> Scope
    Budget --> LLM["<b>LiteLLM Provider Layer</b><br/>Cached memory · Offline tiktoken fallback"]

    subgraph Execution["Execution Runtimes"]
        Docker["<b>DockerRuntime (Default)</b><br/>Hardened container · argv execution"]
        Local["<b>LocalRuntime (Opt-In)</b><br/>--unsafe-local · Shell-free argv"]
        ExtMCP["<b>External MCP</b><br/>blackwall-ad-guardian-mcp (STDIO)"]
    end

    Scope --> Docker
    Scope --> Local
    Scope --> ExtMCP

    subgraph Storage["Persistence & Reporting"]
        Store["<b>SQLite FactStore + OrchestratorDB (WAL)</b><br/>+ artifacts + loot/notes.json"]
        Report["<b>Reports & Benchmarks</b><br/>Markdown Report · campaign report (md/json)"]
    end

    Docker --> Store
    Local --> Store
    ExtMCP --> Store
    Store --> Report
```

For multi-agent Crew flows, `spawn_mcp_agent` propagation, and security layer details, see [docs/architecture.md](docs/architecture.md).

---

## Requirements & Quick Start

- **Python:** `>=3.10` (CI tests `3.10`, `3.11`, and `3.12` on Ubuntu, plus `3.12` on Windows).
- **Container runtime:** Docker is required for the default `DockerRuntime` sandbox.
- **LLM credentials:** At least one provider key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`) and `PENTESTAGENT_MODEL`.
- **Optional AD integration:** An external `ad-guardian` checkout referenced by `AD_GUARDIAN_ROOT` when running the `ad_guardian_audit` playbook.

> [!NOTE]
> The commands below are derived statically from `pentestagent/interface/main.py`, `pyproject.toml`, and `.github/workflows/tests.yml`. They have not yet been smoke-tested against a live Docker daemon, live LLM provider, or Active Directory domain controller.

### 1. Install

```bash
git clone https://github.com/Josue-Quiroa/blackwall.git
cd blackwall

python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

On Windows PowerShell, activate the environment with `.\.venv\Scripts\Activate.ps1`.

### 2. Configure `.env`

Copy `.env.example` to `.env` and set your model, API key, and optional PAYG caps:

```env
OPENAI_API_KEY=your-key
OPENAI_API_BASE=https://relay.example/v1
PENTESTAGENT_MODEL=openai/z-ai/glm-5.3-flash-cybersecurity
MAX_COST_USD=1.00
MAX_STEPS=40
```

### 3. Run

```bash
# Interactive TUI (DockerRuntime default)
pentestagent -t 10.10.0.10

# Non-interactive multi-target run with scope file, budget caps, FactStore, and report
pentestagent run --targets-file targets.txt \
  --max-cost-usd 1.00 --max-steps 40 \
  --facts-db ./loot/facts.db --report auto \
  "Enumerate and verify exposed services"

# Headless multi-agent Crew orchestrator with beta redacted JSONL debug trace
pentestagent run --mode crew --targets-file targets.txt --debug \
  --max-cost-usd 3.00 --max-steps 120 \
  --facts-db ./loot/crew.db --report auto \
  "Assess AD, web, and data-tier posture across all in-scope hosts"

# Read-only Active Directory posture audit via ad-guardian MCP
pentestagent run -t dc01.corp.local --playbook ad_guardian_audit \
  --facts-db ./loot/facts.db --report auto

# Multi-phase orchestrated campaign (cold-resumable Blackboard + benchmark report)
pentestagent campaign run -t 10.10.10.10 --scope 10.10.10.0/24 \
  --max-cost 5.00 --max-steps 100 --objective "Assess lab host"
pentestagent campaign status <campaign_id>
pentestagent campaign inspect <campaign_id> --failed-attempts --artifacts
pentestagent campaign resume <campaign_id>
pentestagent campaign report <campaign_id> --format json --output ./report.json

# Explicit unsafe local opt-in (trusted targets only)
pentestagent run -t 127.0.0.1 --unsafe-local --no-mcp "Check local service"

# Authenticated MCP HTTP/SSE server (loopback only, >=32-char token)
PENTESTAGENT_MCP_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')" \
pentestagent mcp_server --type sse --host 127.0.0.1 --port 8080 --docker
```

### 4. Verify Offline

```bash
pytest tests/ --tb=short -q
pytest tests/orchestrator/ -q --cov=orchestrator --cov-fail-under=92
ruff check pentestagent/ mcp_servers/ orchestrator/ tests/orchestrator/
pyright orchestrator/ tests/orchestrator/
bandit -r orchestrator/
```

---

## Capability & Verification Status

| Subsystem | Verification State | Notes |
| :--- | :--- | :--- |
| **`DockerRuntime` & Compose hardening** | 🟡 Offline-Verified (Live Pending) | Unit/security tests pass; live daemon smoke test pending |
| **`LocalRuntime` opt-in & Scope Gate** | 🟢 Live Lab-Tested | Shell-free `argv`, protected control-file guard, and secret redaction verified in live lab + tests |
| **MCP HTTP/SSE auth & loopback bind** | 🟡 Offline-Verified (Live Pending) | Token/Origin/session rules tested offline; live client test pending |
| **PAYG `BudgetCircuitBreaker` & ledger** | 🟢 Live Lab-Tested | NanoGPT billing, streaming usage, and hard `MAX_COST_USD`/`MAX_STEPS` cutoffs validated live + offline |
| **SQLite `FactStore` & Markdown reports** | 🟢 Live Lab-Tested | WAL concurrency, batch writes, redaction, severity summary, and Verified/Unverified split validated live |
| **Multi-Agent Crew & `--debug` trace** | 🟢 Offline-Verified (Live Re-Test Pending) | `ContextVar` plan isolation, live worker telemetry, `FactStore`-grounded summary, and JSONL debug trace tested offline |
| **`orchestrator/` Multi-Phase Campaigns** | 🟡 Offline-Verified (Live Lab Pending) | 345 tests, **96.67% coverage**, 442-step / 3-cold-resume stress test passing; live 3-level validation documented in [orchestrator-lab-validation.md](docs/orchestrator-lab-validation.md) |
| **`blackwall-ad-guardian-mcp` & playbook** | 🟡 Offline-Verified (Live Pending) | Schema v1.0.0, SHA-256 verification, and 512 KB cap tested offline; live engine test pending |
| **Interactive TUI** | 🟡 Partially Tested Live | Launch, `/crew`, and `/report` exercised; `rewind`/`fork` walkthrough still pending |

---

## Known Limitations

- **Base image vs CI Python version:** `Dockerfile` uses `python:3.14-slim`, while `pyproject.toml` and `.github/workflows/tests.yml` target Python `3.10–3.12`.
- **Deferred upstream pickle loading:** `pentestagent/knowledge/rag.py` still calls `pickle.load()` in `load_index()` (deferred to a dedicated branch).
- **Broken `mcp enable` / `disable` subcommands:** `pentestagent/interface/main.py` calls `manager.set_enabled(...)`, which is not implemented on `MCPManager`.
- **Version metadata drift:** `pyproject.toml` retains upstream `name = "pentestagent"` and `version = "0.2.0"`, while Blackwall releases are tagged `v0.1.2-blackwall-hardened` (plus unreleased fixes).

See [docs/architecture.md#known-limitations](docs/architecture.md#known-limitations) for full context.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| [Architecture & Security](docs/architecture.md) | Execution modes, Crew/subagent flow, defense-in-depth layers, `FactStore` schema, known limitations |
| [CLI & Configuration](docs/cli-and-configuration.md) | All `pentestagent` subcommands, flags, TUI commands, playbooks, tools, `.env` vars, Docker Compose |
| [PAYG Budget Controls](docs/payg-budget.md) | `BudgetCircuitBreaker`, 9 built-in NanoGPT rates, custom pricing overrides, streaming billing, ledger |
| [ad-guardian MCP Integration](docs/ad-guardian-mcp.md) | 5 bounded read-only AD tools, `AD-001`..`AD-008` table, SHA-256 HITL rules, `ad_guardian_audit` playbook |
| [Testing & Verification](docs/testing-and-verification.md) | Offline test commands, CI matrix, security suite map, and live validation checklist |
| [Orchestrator Lab Validation](docs/orchestrator-lab-validation.md) | Native Windows PowerShell protocol for 3-level isolated lab runs, KPI tuning table, and report archival |
| [Phase 1–6 Handoffs](docs/phases/phase-6-handoff.md) | Architecture and verification records across `orchestrator/` Phases 1–6 |
| [CHANGELOG.md](CHANGELOG.md) | Hardening release history (`v0.1.0`, `v0.1.1`, `v0.1.2-blackwall-hardened`, and unreleased fixes) |
| [CLAUDE.md](CLAUDE.md) | Contributor and AI assistant reference with hardened Blackwall defaults |

<details>
<summary>Repository Structure</summary>

```text
blackwall/
├── pentestagent/
│   ├── agents/         # BaseAgent, CrewOrchestrator, hardened WorkerPool, state
│   ├── config/         # Settings dataclass and environment constants
│   ├── interface/      # CLI (main.py, cli.py), shared initializer.py, Textual TUI
│   ├── knowledge/      # Optional RAG engine, embeddings, and ShadowGraph
│   ├── llm/            # LiteLLM wrapper, BudgetCircuitBreaker, cached memory
│   ├── mcp/            # MCP client, STDIO transport, authenticated HTTP/SSE server
│   ├── playbooks/      # thp3_recon, thp3_network, thp3_web, ad_guardian_audit
│   ├── runtime/        # Hardened DockerRuntime default, opt-in LocalRuntime, ToolServer
│   ├── store/          # Stdlib SQLite WAL FactStore and Verified/Unverified reporter
│   ├── tools/          # terminal, browser, web_search, notes, facts, finish, mcp_agent
│   └── workspaces/     # Workspace management and fail-closed scope validation
├── orchestrator/
│   ├── contracts.py, db.py, state_machine.py, artifacts.py
│   ├── stuck_breaker.py, worker.py, snapshot.py, strategist.py
│   ├── runner.py, profiles.py, campaign_cli.py, tui_state.py, metrics.py
├── mcp_servers/
│   └── ad_guardian_mcp.py   # Packaged STDIO server (blackwall-ad-guardian-mcp)
├── mcp_examples/
│   └── stdio/ad-guardian/   # Portable mcp_servers.json example
├── docs/phases/             # Phase 1-6 orchestrator handoffs
├── scripts/                 # setup.sh, setup.ps1, run.sh
├── tests/                   # unit/, security/, orchestrator/, integration/, test_mcp_scaffold.py
├── .github/workflows/       # tests.yml (Ubuntu 3.10-3.12 + Windows 3.12) and docker.yml
├── Dockerfile               # Base image (python:3.14-slim)
├── Dockerfile.kali          # Kali Linux image
└── docker-compose.yml       # Hardened base, kali, and kali-arm64 services
```

</details>

---

## Legal & License

Use Blackwall **only** against systems for which you have explicit written authorization. Unauthorized access is illegal.

Licensed under the [MIT License](LICENSE.txt). Originally forked from [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent).
