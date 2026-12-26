# TDD Evidence Report — Critical Security Hardening

- **Branch:** `fix/critical-security-hardening` (from `main` @ `534b577efe27fb4cb379ed19e43926ddf486c154`)
- **Verified Code HEAD:** `1ab1659`
- **Source Plan:** Approved Implementation Plan (Runtime hardening + Docker default, strictly fail-closed Scope Gate with `finish`/`notes` local exemption, MCP Server STDIO default + `127.0.0.1` + 32-char `PENTESTAGENT_MCP_TOKEN`)
- **Strict Scope Boundary:** Zero changes to `pentestagent/interface/tui.py`, `pentestagent/interface/widgets/*`, `pentestagent/llm/*`, `pentestagent/knowledge/*`, or `pentestagent/mcp/mcp_rag_optimizer.py`.

## User Journeys

1. As an operator running PentestAgent, I want `DockerRuntime` (hardened) to be used by default and `LocalRuntime` to block shell execution unless explicitly opted in with `--unsafe-local`, so untrusted/LLM commands cannot execute arbitrary host shell injections.
2. As an operator defining engagement scope, I want any tool with network/command/external I/O to fail closed when scope is missing, empty, or malformed (while allowing purely local non-network tools `finish` and `notes`), so out-of-scope targets can never be hit.
3. As an operator exposing PentestAgent via MCP, I want `stdio` as the default transport and HTTP/SSE restricted strictly to `127.0.0.1` with a constant-time Bearer token (`>= 32` chars from `PENTESTAGENT_MCP_TOKEN`), loopback `Origin` checks, and validated session IDs.

## Task Report (RED -> GREEN Checkpoints)

| Component | RED Checkpoint | RED Evidence | GREEN Checkpoint | GREEN Evidence |
| :--- | :--- | :--- | :--- | :--- |
| **Runtime & Docker hardening** | `d31a806` | `44 failed` in `tests/security/test_runtime_hardening.py` | `a78dbdb` | `70 passed in 7.96s` (`test_runtime_hardening.py` + `tests/unit/runtime/`) |
| **Fail-closed Scope Gate** | `dfa9c65` | `25 failed, 145 passed in 3.99s` (`test_scope_bypass.py` + `tests/unit/workspaces/`) | `fd4ce2d` | `194 passed in 4.72s` (`test_scope_bypass.py` + `tests/unit/workspaces/` + `test_executor.py`) |
| **MCP Server & CLI defaults** | `77f93a5` | `67 failed, 2 passed` in `tests/security/test_mcp_server_security.py` | `31377ca` | `69 passed in 1.84s` (`test_mcp_server_security.py`) |
| **Integration test fixture** | — | 2 failures in `tests/integration/test_agent_loop.py` after fail-closed gate | `1ab1659` | `23 passed in 0.96s` (`tests/integration/test_agent_loop.py`) |

## Test Specification

| # | Guarantee | Test File | Type | Result |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `LocalRuntime` blocks execution without `allow_unsafe_local=True` or `PENTESTAGENT_UNSAFE_LOCAL=1` | `tests/security/test_runtime_hardening.py` | Security / Unit | PASS |
| 2 | Shell injection payloads (`;`, `&&`, `$(...)`, backticks, pipes, redirections, `\n`, `\x00`) fail closed with zero `create_subprocess_shell` calls | `tests/security/test_runtime_hardening.py` | Security / Unit | PASS |
| 3 | `terminal` passes `working_dir` natively via `cwd` (no `cd ... && ...`) | `tests/security/test_runtime_hardening.py` | Security / Unit | PASS |
| 4 | `DockerRuntime.browser_action("navigate")` uses safe argv `["curl", "-s", "-L", "-o", "/tmp/page.html", "--", url]` | `tests/security/test_runtime_hardening.py` | Security / Unit | PASS |
| 5 | `DockerConfig` defaults to `cap_drop=["ALL"]`, `cap_add=[]`, `security_opt=["no-new-privileges:true"]`, `pids_limit=256` (`NET_ADMIN` only with `vpn_config`) | `tests/security/test_runtime_hardening.py` | Security / Unit | PASS |
| 6 | `build_agent_components` and `run_cli` default to `DockerRuntime` and reject local mode without `unsafe_local=True` | `tests/security/test_runtime_hardening.py` | Security / Unit | PASS |
| 7 | Missing `.active` marker + empty `agent.scope`, empty `targets`, corrupt `meta.yaml`, malformed `agent.scope`, nested target args, and IPv6 literals fail closed | `tests/security/test_scope_bypass.py`, `tests/unit/workspaces/test_validation.py` | Security / Unit | PASS |
| 8 | `ToolExecutor.execute()` and `spawn_child_agent()` enforce fail-closed scope validation | `tests/security/test_scope_bypass.py`, `tests/unit/tools/test_executor.py` | Security / Unit | PASS |
| 9 | Purely local non-network tools (`finish`, `notes`) remain exempt while `terminal`, `browser`, `web_search`, and `target_tool` are blocked | `tests/security/test_scope_bypass.py` | Security / Unit | PASS |
| 10 | `mcp_server` defaults to `stdio` and `127.0.0.1`; rejects non-loopback `--host` and missing/`< 32`-char `PENTESTAGENT_MCP_TOKEN` before binding | `tests/security/test_mcp_server_security.py` | Security / Unit | PASS |
| 11 | HTTP/SSE enforces loopback `Origin` (403), constant-time Bearer auth (401 + `WWW-Authenticate: Bearer`), issued `active_sessions` (400/404), and clean SSE termination on `DELETE` | `tests/security/test_mcp_server_security.py` | Security / Integration | PASS |
| 12 | `ToolServer` defaults to `127.0.0.1`; `mcp_tools` rejects empty/malformed scope; `main()` returns cleanly after `mcp_server` | `tests/security/test_mcp_server_security.py` | Security / Unit | PASS |

## Verification Loop Results

- **Full Suite:** `G:\Blackwall\.venv\Scripts\python.exe -m pytest tests/ --tb=short -q --cov=pentestagent --cov-report=term-missing` → **789 passed, 23 failed in 28.60s**.
  - All 23 failures are pre-existing offline DNS failures resolving `openaipublic.blob.core.windows.net` (`cl100k_base.tiktoken`) in untouched modules: `test_prompt_injection.py` (2), `test_api_base.py` (2), `test_memory.py` (18), `test_reasoning_content.py` (1).
- **Coverage (target modules):**
  - `pentestagent/mcp/server/mcp_transport_streamable_http.py`: **90%** (measured with `omit=[]`; omitted by default in `pyproject.toml`)
  - `pentestagent/workspaces/manager.py`: **90%**
  - `pentestagent/workspaces/validation.py`: **86%**
  - `pentestagent/runtime/runtime.py`: **48%** (unexecuted Playwright browser/proxy methods account for uncovered lines)
  - `pentestagent/runtime/docker_runtime.py`: **40%** (unexecuted live Docker daemon/VPN paths account for uncovered lines)
  - Overall default suite: **42%**
- **Pyright (14 modified production files):** **55 errors, 0 warnings** (baseline: 69 errors → **-14 errors, 0 new errors**; 0 errors in `mcp_tools.py`, `mcp_transport_streamable_http.py`, `tool_server.py`, `terminal/__init__.py`, `manager.py`, `validation.py`).
- **Ruff:** **0 errors** on all 14 modified production files (4 pre-existing/minor auto-fixable style notes in 3 test files: `I001` in `test_scope_bypass.py:7`, `I001` in `test_executor.py:3`, `I001` + `F401` in `test_validation.py:3`).
- **Shell Grep:** `git grep -n -E "create_subprocess_shell|shell=True" -- pentestagent/` → **0 hits**.
- **Secret Scan:** 0 hits in `pentestagent/` or newly modified files; 9 pre-existing synthetic placeholders in `.github/workflows/tests.yml` and `tests/security/test_api_key_leakage.py`.
- **Known Gaps / Notes:**
  - Live Docker daemon execution was not run in this environment (mocked unit/security tests only).
  - `DockerRuntime.proxy_action("start")` still interpolates `port` into `mitmdump -p {port}`, gated by strict non-`bool` `int` range check `1..65535`.
  - Pre-existing offline `tiktoken` DNS failures require network access (or cached `cl100k_base.tiktoken`) to execute those 23 tests.

## Merge Evidence

All RED and GREEN checkpoint commits are preserved via `--no-ff` merges on `fix/critical-security-hardening`:
- `52d0055` merge of `feat/runtime-hardening` (`d31a806` RED, `a78dbdb` GREEN)
- `2c6a500` merge of `feat/scope-hardening` (`dfa9c65` RED, `fd4ce2d` GREEN)
- `33011b4` merge of `feat/mcp-hardening` (`77f93a5` RED, `31377ca` GREEN)
- `1ab1659` integration test scope fixture update
