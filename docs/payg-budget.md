# PAYG Budget Controls

[← Back to README](../README.md) · [Architecture](architecture.md) · [CLI & Configuration](cli-and-configuration.md) · [Testing & Verification](testing-and-verification.md)

`pentestagent/llm/budget.py` implements a fail-closed `BudgetCircuitBreaker` designed for pay-as-you-go (PAYG) API keys and OpenAI-compatible relays such as NanoGPT.

---

## Configuration Precedence & Validation

CLI flags override environment variables:

| Limit | CLI Flag | Environment Variable | Validation Rule |
| :--- | :--- | :--- | :--- |
| **Max USD** | `--max-cost-usd` | `MAX_COST_USD` | Positive finite number (`> 0.0`, rejects `bool`, `NaN`, `Inf`) |
| **Max Steps** | `--max-steps` | `MAX_STEPS` | Positive integer (`> 0`, rejects `bool`, `float`) |
| **Pricing File** | `--pricing-file` | `PENTESTAGENT_PRICING_FILE` | Path to JSON rate table |
| **Inline Pricing** | — | `PENTESTAGENT_MODEL_PRICING_JSON` | Takes precedence over `PENTESTAGENT_PRICING_FILE` |
| **Shared Ledger** | `--budget-ledger` | `PENTESTAGENT_BUDGET_LEDGER` | Cross-process JSON ledger file path |

Invalid values fail closed at startup (`sys.exit(2)` in `main.py`).

---

## Built-In NanoGPT Pricing Rates

`DEFAULT_NANOGPT_RATES` in `pentestagent/llm/budget.py` defines 9 model rates in **USD per 1M tokens**, matched case-insensitively with or without the `openai/` prefix:

| Model Identifier | Input ($ / 1M) | Output ($ / 1M) |
| :--- | ---: | ---: |
| `z-ai/glm-5.3-flash-cybersecurity` | `$0.15` | `$0.50` |
| `z-ai/glm-5.3-flash-apex-abliterated` | `$0.15` | `$0.50` |
| `z-ai/glm-5.3-flash-uncensored` | `$0.20` | `$0.80` |
| `z-ai/glm-5.3-uncensored` | `$0.55` | `$1.40` |
| `z-ai/glm-5.3:thinking` | `$0.60` | `$1.10` |
| `deepseek/deepseek-v4.1-flash-1214-uncensored` | `$0.165` | `$0.66` |
| `openuncensored/deepseek-v4.1-flash-1214-uncensored` | `$0.12` | `$0.45` |
| `dealignai/qwen4-35b-a3b-abliterated` | `$0.05` | `$0.16` |
| `orca/orcacyber-zero-1.5` | `$3.00` | `$7.50` |

### Unpriced Models & Custom Overrides

When `MAX_COST_USD` is active and the selected model matches neither `DEFAULT_NANOGPT_RATES` nor user overrides, `check_before_call()` aborts **before** sending any LLM request with `limit_type="unpriced_model"` and zero retries or summaries.

<details>
<summary>Custom Pricing Override Examples (Env & JSON File)</summary>

Via environment variable (supports glob matching):

```env
PENTESTAGENT_MODEL_PRICING_JSON={"openai/z-ai/glm-5.3-*":{"input":0.15,"output":0.50}}
```

Via `--pricing-file pricing.json` (matching the same structure):

```json
{
  "openai/custom/my-model": {
    "input": 0.20,
    "output": 0.80
  }
}
```

</details>

---

## Streaming & Memory Accounting

- **Streaming usage (`LLM.generate_stream()`):** Sends `stream_options={"include_usage": True}` for non-Anthropic providers, retrying once without `stream_options` if the endpoint rejects it. Captures `usage` chunks cleanly (including chunks where `choices=[]`).
- **Offline token fallback:** If a provider omits usage metadata, Blackwall falls back to offline token estimation via `ConversationMemory.get_total_tokens()`.
- **Summary caching & offline `tiktoken`:** `ConversationMemory` caches summaries across turns and uses a one-shot offline fallback when `tiktoken` cannot reach remote encoding assets. Summarization calls bill USD without consuming an agent step.
- **Reasoning continuity:** `AgentMessage` and `LLM.generate()` preserve and forward `reasoning_content` across multi-turn tool-calling loops (for DeepSeek/GLM models via LiteLLM).
- **Optional MCP RAG optimizer:** `pentestagent/mcp/mcp_rag_optimizer.py` auto-disables when a server exposes `<= 40` tools or lacks embedding config, initializes lazily, and falls back to keyword matching at runtime.

---

## Cross-Process Ledger & Subagent Safety

- **Atomic OS-locked ledger:** Uses a sibling `.lock` file with `msvcrt.locking` on Windows and `fcntl.flock` on POSIX, plus temp-file `os.replace()` writes and a short Windows sharing-lock retry loop.
- **Fail-closed corruption handling:** If an existing ledger file cannot be read, parsed, or validated, `BudgetCircuitBreaker` raises `BudgetExceededError(limit_type="ledger_corrupted")` without resetting cumulative spend or overwriting the corrupt file.
- **Clamped subagents:** Child MCP servers spawned via `spawn_mcp_agent` receive `--budget-ledger` and clamp their local sub-limits to the remaining parent budget. Reconciliation deduplicates records via `record_id`.
- **Clean cutoff & secret safety:** When a limit triggers, `save_system_note()` writes `budget_circuit_breaker_stop` to `loot/notes.json` and the agent exits cleanly to `AgentState.COMPLETE` with no extra retries or LLM summaries. Traces, ledgers, and checkpoint notes use allowlisted fields.

> [!NOTE]
> All budget accounting and ledger invariants above are verified offline with mocked LLM responses. Live provider streaming usage behavior (including NanoGPT relay compatibility) remains on the [Live Validation Checklist](testing-and-verification.md#live-validation-checklist).
>
> Multi-phase orchestrated campaigns (`pentestagent campaign run|resume`, see [CLI & Configuration](cli-and-configuration.md#campaign-subcommands-orchestratorcampaign_cli)) reuse `BudgetCircuitBreaker` for fail-closed two-level enforcement (global campaign cap + per-task cap) with snapshot-delta anti-double-counting.
