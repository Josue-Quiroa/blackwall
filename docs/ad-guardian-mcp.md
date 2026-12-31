# ad-guardian MCP Integration

[← Back to README](../README.md) · [Architecture](architecture.md) · [CLI & Configuration](cli-and-configuration.md) · [Testing & Verification](testing-and-verification.md)

`blackwall-ad-guardian-mcp` (`mcp_servers/ad_guardian_mcp.py`) is a packaged, zero-extra-dependency STDIO JSON-RPC 2.0 server that connects Blackwall to `ad-guardian` for **read-only Active Directory posture auditing**.

---

## Integration Architecture

Separating deterministic auditing from LLM-driven validation prevents blind AD enumeration and keeps remediation strictly human-in-the-loop (HITL).

```mermaid
sequenceDiagram
    participant Op as "Operator / Playbook (ad_guardian_audit)"
    participant BW as "Blackwall Agent + Scope Gate"
    participant Mgr as "MCPManager (propagates PENTESTAGENT_FACTS_DB)"
    participant MCP as "blackwall-ad-guardian-mcp (STDIO JSON-RPC 2.0)"
    participant ADG as "ad-guardian (JSON / Snapshot / Engine)"
    participant DB as "SQLite FactStore (findings.external_ref)"

    Op->>BW: "pentestagent run -t dc01.corp.local --playbook ad_guardian_audit"
    BW->>Mgr: "Connect mcp_servers.json"
    Mgr->>MCP: "Spawn STDIO with PENTESTAGENT_FACTS_DB"
    BW->>MCP: "adg_run_audit (1 mutually exclusive mode)"
    MCP->>ADG: "Load JSON or run subprocess (shell=False, timeout)"
    ADG-->>MCP: "Schema v1.0.0 result (AD-001..AD-008)"
    BW->>MCP: "adg_list_findings / adg_get_finding (paginated)"
    MCP->>DB: "Enrich objects with FactStore status"
    BW->>MCP: "adg_attach_poc (action=attach, evidence required for verified=true)"
    MCP->>DB: "Upsert finding by external_ref"
    BW->>MCP: "adg_suggest_remediation (SHA-256 verified text only)"
    MCP-->>BW: "execution_performed=false, requires_human_review=true"
```

---

## Bounded MCP Tools (5)

None of the `adg_*` tools are listed in `EXEMPT_LOCAL_TOOLS`. Every invocation passes through Blackwall's fail-closed scope gate.

| Tool | Required Args | Key Behavior & Limits |
| :--- | :--- | :--- |
| **`adg_run_audit`** | 1 exclusive mode: `audit_result_path` \| `snapshot_path` \| `target` | Validates `.json`, `20 MB` cap, and Schema v1.0.0 (`AD-001`..`AD-008`). Accepts `remediation_dir`, `language` (`es`\|`en`), `query_all_dcs`, `timeout_seconds` (`5..600`, default `60`). |
| **`adg_list_findings`** | — | Returns compact filterable summary by `audit_id`, `status` (default `fail`; allows `pass`, `indeterminate`, `all`), `severity`, or `rule_id`. |
| **`adg_get_finding`** | `rule_id` | Returns rule metadata and paginated `affected_objects` (`offset >= 0`, `limit 1..100`, default `25`), enriched with `external_ref` and `FactStore` status. `256 KB` payload cap. |
| **`adg_suggest_remediation`** | `rule_id` | Returns `RemediationPlan` and SHA-256 verified PowerShell 5.1+ remediation/rollback text (`include_scripts` default `true`). **Never executes scripts.** `512 KB` serialized wire cap. |
| **`adg_attach_poc`** | `action` (`get`\|`attach`), `rule_id` | Queries or upserts findings in the shared SQLite `FactStore` using canonical `external_ref`. `verified=true` requires non-empty `evidence_cmd` or `evidence_output`. |

---

## Rules Covered (`AD-001`..`AD-008`)

Schema v1.0.0 parity verified offline against `ad-guardian`:

| Rule ID | Focus Area | MITRE ATT&CK | Remediation / Rollback Scripts |
| :--- | :--- | :--- | :--- |
| **`AD-001`** | Kerberoasting exposure | `T1558.003` | `remediate_AD-001.ps1` / `rollback_AD-001.ps1` |
| **`AD-002`** | AS-REP Roasting exposure | `T1558.004` | `remediate_AD-002.ps1` / `rollback_AD-002.ps1` |
| **`AD-003`** | SMB / LDAP signing | `T1557.001`, `T1187` | `remediate_AD-003.ps1` / `rollback_AD-003.ps1` |
| **`AD-004`** | Print Spooler exposure | `T1187`, `T1021` | `remediate_AD-004.ps1` / `rollback_AD-004.ps1` |
| **`AD-005`** | Unconstrained Delegation | `T1558`, `T1134` | `remediate_AD-005.ps1` / `rollback_AD-005.ps1` |
| **`AD-006`** | Stale privileged accounts | `T1078.002` | `remediate_AD-006.ps1` / `rollback_AD-006.ps1` |
| **`AD-007`** | Domain password/lockout policy & MAQ | `T1110`, `T1136` | `remediate_AD-007.ps1` / `rollback_AD-007.ps1` |
| **`AD-008`** | Dangerous ACLs (Tier-0 / GPO) | `T1003.006`, `T1222.001` | `remediate_AD-008.ps1` / `rollback_AD-008.ps1` |

---

## Security Invariants

- **No shell execution:** Subprocess invocations use explicit `argv` arrays, `shell=False`, and bounded timeouts (`5..600s`).
- **Target validation:** Rejects whitespace, quotes, control chars, and shell metacharacters against PowerShell parameter injection (`MAX_TARGET_LENGTH = 253`).
- **Fail-closed script integrity:** Matches script filenames strictly against `^(?:remediate|rollback)_AD-00[1-8]\.ps1$`, checks path containment and symlinks, and verifies SHA-256 digests against `manifest.sha256` using `hmac.compare_digest` (handles CRLF/LF and `  `/` *` formats).
- **HITL guarantee:** `adg_suggest_remediation` always returns `execution_performed: False` and `requires_human_review: True`.
- **STDIO wire caps:** `MAX_SCRIPT_FILE_BYTES = 512 KB`, `MAX_GET_FINDING_BYTES = 256 KB`, and `MAX_REMEDIATION_RESPONSE_BYTES = 512 KB` serialized JSON-RPC cap (omitting script bodies with `scripts_included: False` and `truncated_for_size: True` when exceeded). `StdioTransport.send()` wraps `(asyncio.LimitOverrunError, ValueError)`.
- **Explicit UTF-8 framing:** Configured for cross-platform Windows/Linux STDIO compatibility.

### Canonical `external_ref` Contract

Findings persisted via `adg_attach_poc` use the canonical key format:

```text
adg:<domain_sid>:<rule_id>[:<object_id>]
```

Because `findings.external_ref` carries a partial unique index in `FactStore`, repeated runs correlate and promote findings deterministically without duplicating rows.

---

## Portable Configuration

Copy [mcp_examples/stdio/ad-guardian/mcp_servers.json](../mcp_examples/stdio/ad-guardian/mcp_servers.json) to your working directory and point `AD_GUARDIAN_ROOT` at your `ad-guardian` checkout:

```json
{
  "mcpServers": {
    "ad-guardian": {
      "command": "blackwall-ad-guardian-mcp",
      "args": [],
      "env": {
        "AD_GUARDIAN_ROOT": "/path/to/ad-guardian"
      },
      "description": "Read-only ad-guardian Active Directory posture auditor (5 bounded tools, zero remediation execution)"
    }
  }
}
```

### `ad_guardian_audit` Playbook Phases

`pentestagent/playbooks/ad_guardian_audit.py` runs in `mode="agent"` with `max_loops=40`:

1. **Deterministic AD Audit Ingestion:** Run `adg_run_audit` and `adg_list_findings(status="fail")`; confirm scope before any live check.
2. **Prioritization & Fact Correlation:** Paginate high/critical rules with `adg_get_finding` and correlate with `query_facts`.
3. **Scoped Exposure Validation:** Confirm real exploitability strictly within authorized scope without modifying domain objects.
4. **Evidence Persistence:** Query/promote outcomes with `adg_attach_poc` (`verified=True` only when backed by real evidence).
5. **HITL Remediation & Rollback Review:** Call `adg_suggest_remediation` and summarize risk tier, prerequisites, rollback steps, and `-WhatIf` previews for human approval.

> [!NOTE]
> `ad_guardian_audit.py` references RBCD paths under `AD-008` in its prompt guidance, though the upstream Rust rule currently evaluates Tier-0/GPO ACLs without `msDS-AllowedToActOnBehalfOfOtherIdentity`. Live smoke testing against `ad-guardian-engine.exe` is pending — see [Live Validation Checklist](testing-and-verification.md#live-validation-checklist).
>
> In orchestrated campaigns (`orchestrator/profiles.py`), the `ad` profile exposes all 5 `adg_*` tools and the `verify` profile exposes `adg_list_findings`, `adg_get_finding`, and `adg_attach_poc`, degrading cleanly to local/core tools when `ad-guardian` is not connected.
