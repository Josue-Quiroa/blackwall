# Changelog

All notable changes to **Blackwall** (hardened fork of [`GH05TCREW/pentestagent`](https://github.com/GH05TCREW/pentestagent)) are documented in this file.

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
