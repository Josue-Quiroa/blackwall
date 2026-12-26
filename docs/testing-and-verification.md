# Testing & Verification

[← Back to README](../README.md) · [Architecture](architecture.md) · [CLI & Configuration](cli-and-configuration.md) · [PAYG Budget](payg-budget.md)

Blackwall's hardening milestones (`v0.1.0` and `v0.1.1-blackwall-hardened`) were built using offline RED/GREEN TDD cycles. According to [CHANGELOG.md](../CHANGELOG.md), the latest offline release suite reports **1,049 tests passing**.

---

## Local Offline Verification Commands

All commands below match `.github/workflows/tests.yml` and run without network access or real LLM API keys:

```bash
# Full test suite (unit, security, integration)
pytest tests/ --tb=short -q

# Coverage matching CI (pentestagent + mcp_servers)
pytest tests/unit/ tests/security/ --tb=short -v \
  --cov=pentestagent --cov=mcp_servers --cov-fail-under=30

# Blocking lint check
ruff check pentestagent/ mcp_servers/

# Blocking type check on the 14 hardened core modules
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

---

## Test Suite Map

| Directory / File | Scope |
| :--- | :--- |
| **`tests/security/test_ad_guardian_mcp_security.py`** | STDIO framing, path containment, SHA-256 verification, scope gate, 512 KB cap |
| **`tests/security/test_api_key_leakage.py`** | Secret redaction across traces, ledgers, and errors |
| **`tests/security/test_command_injection.py`** | Shell-free `argv` parsing and `copy_to_container()` injection guards |
| **`tests/security/test_mcp_server_security.py`** | Loopback bind, `PENTESTAGENT_MCP_TOKEN`, `Origin`, and session checks |
| **`tests/security/test_pickle_deserialization.py`** | RAG `index.pkl` deserialization coverage (upstream `HIGH-4` deferred) |
| **`tests/security/test_prompt_injection.py`** | Prompt injection boundaries |
| **`tests/security/test_runtime_hardening.py`** | `DockerRuntime` caps, Compose hardening, and `LocalRuntime` opt-in gates |
| **`tests/security/test_scope_bypass.py`** | Fail-closed scope validation for structured args and free-text commands |
| **`tests/security/test_worker_pool_isolation.py`** | Crew `WorkerPool` runtime reuse and scope propagation |
| **`tests/unit/`** | 11 subpackages (`agents`, `config`, `interface`, `knowledge`, `llm`, `mcp`, `playbooks`, `runtime`, `store`, `tools`, `workspaces`) + `test_ci_workflow_contract.py` |
| **`tests/integration/test_agent_loop.py`** | End-to-end mocked agent loop |
| **`tests/test_mcp_scaffold.py`** | MCP server scaffolding checks |

---

## CI Pipeline (`.github/workflows/tests.yml`)

| Job | Runner & Python | Checks & Gate |
| :--- | :--- | :--- |
| **`unit-tests`** | `ubuntu-latest` (`3.10`, `3.11`, `3.12`) | `pytest tests/unit/ tests/security/` with `--cov=pentestagent --cov=mcp_servers --cov-fail-under=30` (dummy API keys) |
| **`integration-tests`** | `ubuntu-latest` (`3.12`) | `pytest tests/integration/` after `unit-tests` |
| **`coverage-report`** | `ubuntu-latest` (`3.12`, PR to `main`) | Combined `pytest tests/` with `--cov=pentestagent --cov=mcp_servers --cov-fail-under=30` |
| **`windows-unit-tests`** | `windows-latest` (`3.12`) | Offline `pytest tests/unit/ tests/security/` with `--cov=pentestagent --cov=mcp_servers --cov-fail-under=30` |
| **`lint`** | `ubuntu-latest` (`3.12`) | Blocking `ruff check pentestagent/ mcp_servers/` and `pyright` on 14 core modules; advisory `black --check pentestagent/` |

> [!NOTE]
> CI injects placeholder credentials (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `PENTESTAGENT_MODEL=gpt-4o`) and installs `.[dev]` without optional `rag` or `playwright` browser binaries.

---

## Live Validation Checklist

Complete these manual checks in an authorized lab before using Blackwall for live engagements:

- [ ] **Docker daemon & images:** Build `Dockerfile` (`base`) and `Dockerfile.kali` (`--profile kali`), then run `DockerRuntime` live to confirm `cap_drop=["ALL"]`, `no-new-privileges:true`, `pids_limit=256`, and `copy_to_container()` work on the target Docker engine.
- [ ] **Live LLM & relay billing:** Run a small capped session (e.g., `--max-cost-usd 0.25 --max-steps 15`) against a real provider or OpenAI-compatible relay (such as NanoGPT) and verify streaming `usage` chunks, `BudgetCircuitBreaker` cutoff, and `budget_circuit_breaker_stop` note output.
- [ ] **Live `ad-guardian` engine smoke test:** Execute `blackwall-ad-guardian-mcp` against the real `ad-guardian-engine.exe` binary with a fixture JSON (e.g., `02_typical_smb.json`) and/or a lab Domain Controller, confirming `manifest.sha256` verification and `FactStore` promotion via `adg_attach_poc`.
- [ ] **Interactive TUI session:** Launch `pentestagent -t <lab-target>`, exercise `/assist`, `/agent`, `/crew`, `/report`, `rewind`, and `>> fork`, and confirm Markdown report separation.
- [ ] **Authenticated MCP HTTP/SSE server:** Start `pentestagent mcp_server --type sse --host 127.0.0.1 --port 8080 --docker` with a `>=32`-char `PENTESTAGENT_MCP_TOKEN` and verify Bearer auth, `Origin` enforcement (`403`), and session handling against a real MCP client.
