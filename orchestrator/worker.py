"""Ephemeral single-task worker for Blackwall Phase 3 orchestration.

Runs a single ``TaskRecord`` with a 100% clean message history, bounded initial
context (<= 1,500 tokens), active ``ArtifactMiddleware``, two-level fail-closed
budget enforcement (global ``budget.py`` breaker + local task limits),
``StuckBreaker`` loop/stagnation detection, and guaranteed Pydantic
``WorkerResult`` persistence.
"""

from __future__ import annotations

import inspect
import json
import logging
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Optional

from pydantic import ValidationError

from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    estimate_call_cost,
)
from pentestagent.store.sqlite_store import FactStore, redact_secrets_in_text
from pentestagent.tools.executor import ToolExecutor
from pentestagent.tools.registry import Tool

from .artifacts import (
    ArtifactMiddleware,
    ArtifactStore,
    create_artifact_tools,
    extract_exit_code,
    sanitize_output_text,
)
from .contracts import (
    FailedAttemptRecord,
    TaskRecord,
    TaskStatus,
    WorkerResult,
    WorkerStatus,
)
from .db import OrchestratorDB
from .profiles import resolve_profile_tools
from .snapshot import estimate_tokens
from .state_machine import TaskNotFoundError, TaskStateMachine
from .stuck_breaker import (
    StuckAction,
    StuckBreaker,
    StuckBreakerConfig,
    normalize_call_signature,
)

if TYPE_CHECKING:
    from .tui_state import CampaignEvent

logger = logging.getLogger(__name__)

_TOKEN_ENCODER: Any = None
_TOKEN_ENCODER_ATTEMPTED = False
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
_ALLOWED_RESULT_KEYS = frozenset(WorkerResult.model_fields.keys())
_TRUNCATION_MARKER = "\n...[context truncated to token budget]"

_WORKER_SYSTEM_PROMPT = (
    "You are an isolated, single-task Blackwall execution worker. "
    "Use the provided tools strictly within scope to satisfy the task's acceptance criteria.\n"
    "Runtime rules:\n"
    "- `terminal` executes a single direct command with NO shell (argv only): NEVER use pipes (`|`), "
    "chaining (`;`, `&&`, `||`), redirections (`>`, `<`, `2>/dev/null`, `2>&1`), `sudo`/`su`/`pkexec`, "
    "package installers (`pip`, `apt`, `dpkg`, `npm`), `bash -c`, `setsid`, `nohup`, background daemons, "
    "or literal newlines in `python3 -c` (use single-line `;`).\n"
    "- For `nmap`, use `--host-timeout 60s` and avoid `--version-all`.\n"
    "- Do NOT run multi-binary `which a b c` checks (exits 1 if any binary is missing) or tool-hunting (`ls /usr/bin`, `find /`). "
    "Obey `Tools:` / `Missing:` in `Runtime:` (NEVER call binaries in `Missing:`); "
    "if `smbclient(impacket)` is listed, do NOT pass Samba `-L //host -N` flags — prefer `netexec smb` over `smbclient -L` "
    "(`netexec` has NO `rpc` protocol; `netexec ldap --query FILTER ATTRS` uses positional args).\n"
    "- If output is offloaded (`[artifact_offloaded] artifact_id=...`), inspect it with "
    "`grep_artifact` or `read_artifact_lines` instead of re-running the command.\n"
    "- Batch confirmed hosts/services/credentials/findings in `record_fact` (`entity=\"host\"` with `services=[...]` or batch `records`). "
    "Record ONLY confirmed `open` ports in `entity=\"service\"` (NEVER `filtered` or `closed`). "
    "Record `entity=\"credential\"` ONLY for actual discovered/validated secrets (password/hash/token/key) — NEVER save public contact emails without a secret as `secret_type=\"password\"` (put emails in a `finding`). "
    "Use `severity=\"info\"` for denied/hardened checks (`STATUS_ACCESS_DENIED`, `Login failed`, `anonymous bind rejected`, `hardened`); reserve `low`/`medium`/`high`/`critical` for real exposures (e.g., IDOR, SMB `signing:False`, weak auth). "
    "Normalize `nmap` LDAP banner domain suffixes (e.g., `ninja.hack0.` -> `ninja.hack`). "
    "Consolidate repetitive findings on the same vector/endpoint (e.g., IDs `1..12`) into 1 consolidated finding. "
    "Return final JSON immediately once acceptance criteria are met, "
    "and NEVER repeat vectors listed under `Negative Memory (failed_attempts)`.\n"
    "- Anti-lockout: when lockout threshold is unknown, NEVER test more than 1-2 passwords "
    "per user on ANY authenticated service (AD/SMB/WinRM/MSSQL; avoid KDC_ERR_CLIENT_REVOKED).\n"
    "When done, respond with NO tool calls and a JSON object matching: "
    '{"status": "completed|failed|stuck|interrupted", "summary": "...", '
    '"new_facts_count": 0, "failed_attempts": [], "suggested_next_vectors": [], '
    '"steps_used": 0, "cost_used_usd": 0.0}.'
)

_CLOSING_SYSTEM_PROMPT = (
    "You are synthesizing a final handoff report for a stopped task. "
    "Do NOT request tools. Return ONLY a strict JSON object with keys: "
    "status, summary, new_facts_count, failed_attempts, suggested_next_vectors, "
    "steps_used, cost_used_usd. Each failed_attempts item must have: "
    "host, service, technique, reason, and optional evidence_artifact_id. "
    "Keep failed_attempts concise and deduplicated (at most 5 entries) so the JSON fits cleanly."
)


class WorkerBudgetExceededError(BudgetExceededError):
    """Raised immediately when the global budget circuit breaker trips during a task."""

    def __init__(
        self,
        base_exc: BudgetExceededError,
        *,
        task_id: str,
        campaign_id: str,
        worker_result: WorkerResult,
        task_record: TaskRecord,
    ) -> None:
        super().__init__(
            limit_type=base_exc.limit_type,
            reason=base_exc.reason,
            snapshot=base_exc.snapshot,
        )
        self.task_id = task_id
        self.campaign_id = campaign_id
        self.worker_result = worker_result
        self.task_record = task_record


@dataclass(frozen=True)
class WorkerConfig:
    """Bounded operational defaults for ``EphemeralWorker``."""

    max_initial_context_tokens: int = 1500
    tool_timeout_sec: int = 120
    closing_max_tokens: int = 1200
    include_artifact_tools: bool = True
    enforce_tool_profile: bool = False
    stuck_config: Optional[StuckBreakerConfig] = None

    def __post_init__(self) -> None:
        if not isinstance(self.enforce_tool_profile, bool):
            raise ValueError("enforce_tool_profile must be a boolean")
        if (
            isinstance(self.max_initial_context_tokens, bool)
            or not isinstance(self.max_initial_context_tokens, int)
            or self.max_initial_context_tokens < 1
        ):
            raise ValueError("max_initial_context_tokens must be a positive integer")
        if (
            isinstance(self.tool_timeout_sec, bool)
            or not isinstance(self.tool_timeout_sec, int)
            or self.tool_timeout_sec < 1
        ):
            raise ValueError("tool_timeout_sec must be a positive integer")
        if (
            isinstance(self.closing_max_tokens, bool)
            or not isinstance(self.closing_max_tokens, int)
            or self.closing_max_tokens < 1
        ):
            raise ValueError("closing_max_tokens must be a positive integer")


@dataclass(frozen=True)
class _StepTraceEntry:
    step_number: int
    tool_name: str
    technique: str
    exit_code: int
    tool_exception: bool
    error_text: str
    artifact_id: Optional[str]
    new_facts_count: int


def _get_token_encoder() -> Any:
    global _TOKEN_ENCODER, _TOKEN_ENCODER_ATTEMPTED
    if not _TOKEN_ENCODER_ATTEMPTED:
        _TOKEN_ENCODER_ATTEMPTED = True
        try:
            import tiktoken

            _TOKEN_ENCODER = tiktoken.get_encoding("cl100k_base")
        except Exception as exc:
            logger.debug("tiktoken unavailable, using deterministic fallback: %s", exc)
            _TOKEN_ENCODER = None
    return _TOKEN_ENCODER


def count_tokens(text: str) -> int:
    """Estimate token count deterministically using tiktoken or offline fallback."""
    if not text:
        return 0
    encoder = _get_token_encoder()
    if encoder is not None:
        return len(encoder.encode(text))
    return max(int(len(text.split()) * 1.3), (len(text) + 3) // 4, 1)


def truncate_to_token_budget(text: str, max_tokens: int) -> str:
    """Truncate ``text`` cleanly so ``count_tokens(result) <= max_tokens``."""
    if max_tokens <= 0 or not text:
        return ""
    if count_tokens(text) <= max_tokens:
        return text

    marker = _TRUNCATION_MARKER
    if count_tokens(marker) >= max_tokens:
        lo, hi = 0, len(text)
        best = ""
        while lo <= hi:
            mid = (lo + hi) // 2
            candidate = text[:mid]
            if count_tokens(candidate) <= max_tokens:
                best = candidate
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    lo, hi = 0, len(text)
    best = marker
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = text[:mid].rstrip() + marker
        if count_tokens(candidate) <= max_tokens:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _redact_clip(text: str, max_len: int) -> str:
    cleaned = sanitize_output_text(text, redact_secrets=True).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) <= max_len:
        return cleaned
    if max_len <= 3:
        return cleaned[:max_len]
    return cleaned[: max_len - 3] + "..."


def _redact_payload(payload: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in payload.items():
        if isinstance(val, str):
            out[key] = redact_secrets_in_text(val)
        else:
            out[key] = val
    return out


def _count_facts(fact_store: Optional[FactStore]) -> int:
    if fact_store is None:
        return 0
    summary = fact_store.get_summary()
    return (
        int(summary.get("hosts", 0))
        + int(summary.get("services", 0))
        + int(summary.get("credentials", 0))
        + int(summary.get("findings_total", 0))
    )


def _extract_usage_tokens(usage: Any) -> tuple[int, int]:
    if not isinstance(usage, dict):
        return 0, 0
    raw_p = usage.get("prompt_tokens", 0)
    raw_c = usage.get("completion_tokens", 0)
    p = int(raw_p) if isinstance(raw_p, (int, float)) and not isinstance(raw_p, bool) else 0
    c = int(raw_c) if isinstance(raw_c, (int, float)) and not isinstance(raw_c, bool) else 0
    return max(0, p), max(0, c)


_MAX_WORKER_PROMPT_TOKENS = 5800
_KEEP_RECENT_TOOL_MSGS = 3
_MAX_OLDER_TOOL_CHARS = 500
_COMPACTED_TOOL_SUFFIX = (
    "\n...[older tool output compacted; re-read artifact or query_facts if needed]"
)


def _llm_supports_kwarg(fn: Any, kwarg: str) -> bool:
    """Return True if ``fn`` accepts ``kwarg`` explicitly or via ``**kwargs``."""
    try:
        sig = inspect.signature(fn)
    except (ValueError, TypeError):
        return False
    for name, param in sig.parameters.items():
        if name == kwarg or param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
    return False


def _estimate_messages_tokens(messages: Sequence[dict[str, Any]]) -> int:
    total = 0
    for msg in messages:
        content = msg.get("content")
        if content:
            total += estimate_tokens(str(content))
        tcs = msg.get("tool_calls")
        if tcs:
            total += estimate_tokens(json.dumps(tcs, ensure_ascii=False))
    return total


def _compact_messages_for_llm(
    messages: Sequence[dict[str, Any]],
    *,
    max_prompt_tokens: int = _MAX_WORKER_PROMPT_TOKENS,
    keep_recent_tool_msgs: int = _KEEP_RECENT_TOOL_MSGS,
    max_older_tool_chars: int = _MAX_OLDER_TOOL_CHARS,
) -> list[dict[str, Any]]:
    """Compact older oversized tool outputs without mutating caller messages."""
    if _estimate_messages_tokens(messages) <= max_prompt_tokens:
        return list(messages)

    tool_indices = [idx for idx, msg in enumerate(messages) if msg.get("role") == "tool"]
    protected_indices = (
        set(tool_indices[-keep_recent_tool_msgs:])
        if keep_recent_tool_msgs > 0
        else set()
    )

    compacted: list[dict[str, Any]] = []
    for idx, msg in enumerate(messages):
        if idx in protected_indices or msg.get("role") != "tool":
            compacted.append(msg)
            continue
        raw = str(msg.get("content") or "")
        if len(raw) <= max_older_tool_chars:
            compacted.append(msg)
            continue
        if raw.startswith("[artifact_offloaded]"):
            first_nl = raw.find("\n")
            if first_nl >= 0:
                header = raw[:first_nl]
                snippet = raw[first_nl + 1 : first_nl + 201].rstrip()
                head = f"{header}\n{snippet}" if snippet else header
            else:
                head = raw[:350].rstrip()
        else:
            head = raw[:350].rstrip()
        max_head = max(0, max_older_tool_chars - len(_COMPACTED_TOOL_SUFFIX))
        if len(head) > max_head:
            head = head[:max_head].rstrip()
        new_msg = dict(msg)
        new_msg["content"] = f"{head}{_COMPACTED_TOOL_SUFFIX}"
        compacted.append(new_msg)
    return compacted


def _extract_or_estimate_tokens(
    response: Any,
    system_prompt: str,
    messages: Sequence[dict[str, Any]],
) -> tuple[int, int, bool]:
    usage = getattr(response, "usage", None)
    if isinstance(usage, dict):
        p_tok, c_tok = _extract_usage_tokens(usage)
        return p_tok, c_tok, False
    prompt_parts = [system_prompt]
    for msg in messages:
        content = msg.get("content")
        if content:
            prompt_parts.append(str(content))
        tcs = msg.get("tool_calls")
        if tcs:
            prompt_parts.append(json.dumps(tcs, ensure_ascii=False))
    p_est = estimate_tokens("\n".join(prompt_parts))
    c_est = estimate_tokens(str(getattr(response, "content", None) or ""))
    return p_est, c_est, True


def _parse_tool_call(call: Any, index: int) -> tuple[str, str, dict[str, Any]]:
    call_id = (
        str(call.id)
        if hasattr(call, "id") and call.id is not None
        else (str(call["id"]) if isinstance(call, dict) and "id" in call else f"call_{index}")
    )
    func = getattr(call, "function", None)
    if func is not None:
        name = str(getattr(func, "name", "") or "")
        raw_args = getattr(func, "arguments", {})
    elif isinstance(call, dict):
        name = str(call.get("name", "") or "")
        raw_args = call.get("arguments", {})
    else:
        return call_id, "", {}

    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            args = parsed if isinstance(parsed, dict) else {"value": parsed}
        except json.JSONDecodeError:
            args = {"raw": raw_args}
    elif isinstance(raw_args, dict):
        args = dict(raw_args)
    else:
        args = {}
    return call_id, name, args


def _tool_call_to_llm_dict(
    call_id: str, name: str, arguments: dict[str, Any]
) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {
            "name": name,
            "arguments": json.dumps(arguments, ensure_ascii=False),
        },
    }


def _extract_json_object(raw_text: str) -> Optional[dict[str, Any]]:
    text = raw_text.strip()
    if not text:
        return None
    candidates = [text]
    for match in _JSON_FENCE_RE.finditer(text):
        candidates.append(match.group(1).strip())
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _build_initial_prompt(
    task: TaskRecord,
    initial_context: str,
    max_tokens: int,
) -> str:
    criteria = "\n".join(f"- {item}" for item in task.acceptance_criteria)
    header = (
        f"Task ID: {task.id}\n"
        f"Host: {task.host}\n"
        f"Phase: {task.phase.value}\n"
        f"Tool Profile: {task.tool_profile}\n"
        f"Objective: {task.objective}\n"
        f"Acceptance Criteria:\n{criteria}\n"
        f"Step Budget: {task.max_steps} | Cost Cap (USD): {task.max_cost_usd:.4f}\n"
    )
    if not initial_context.strip():
        return truncate_to_token_budget(header, max_tokens)

    prefix = f"{header}\nContext:\n"
    prefix_tokens = count_tokens(prefix)
    if prefix_tokens >= max_tokens:
        return truncate_to_token_budget(header, max_tokens)

    remaining_tokens = max_tokens - prefix_tokens
    clipped_context = truncate_to_token_budget(
        redact_secrets_in_text(initial_context.strip()), remaining_tokens
    )
    full = f"{prefix}{clipped_context}"
    return truncate_to_token_budget(full, max_tokens)


class EphemeralWorker:
    """Executes one orchestrated task with isolated history and fail-closed guards."""

    def __init__(
        self,
        *,
        db: OrchestratorDB,
        state_machine: TaskStateMachine,
        llm: Any,
        runtime: Any,
        tools: Sequence[Tool],
        artifact_middleware: Optional[ArtifactMiddleware] = None,
        artifact_store: Optional[ArtifactStore] = None,
        budget_breaker: Optional[BudgetCircuitBreaker] = None,
        fact_store: Optional[FactStore] = None,
        scope: Optional[Sequence[str]] = None,
        config: Optional[WorkerConfig] = None,
        on_event: Optional[Callable[[CampaignEvent], None]] = None,
    ) -> None:
        self.db = db
        self.state_machine = state_machine
        self.llm = llm
        self.runtime = runtime
        self.tools = list(tools)
        self.artifact_middleware = artifact_middleware
        self.artifact_store = artifact_store
        self.budget_breaker = budget_breaker
        self.fact_store = fact_store
        self.scope = list(scope) if scope is not None else None
        self.config = config if config is not None else WorkerConfig()
        self.on_event = on_event

    def _emit_event(
        self,
        *,
        event_type: Any,
        task: TaskRecord,
        task_steps: int,
        task_cost_usd: float,
        message: str = "",
        campaign_status: Optional[str] = None,
    ) -> None:
        if self.on_event is None:
            return
        from .tui_state import CampaignEvent

        camp = self.db.get_campaign(task.campaign_id)
        event = CampaignEvent(
            event_type=event_type,
            campaign_id=task.campaign_id,
            campaign_status=campaign_status or (camp.status.value if camp else None),
            task_id=task.id,
            phase=task.phase.value,
            tool_profile=task.tool_profile,
            attempts=task.attempts,
            max_attempts=task.max_attempts,
            task_steps=task_steps,
            task_max_steps=task.max_steps,
            task_cost_usd=task_cost_usd,
            task_max_cost_usd=task.max_cost_usd,
            campaign_steps=camp.steps_used if camp else None,
            campaign_max_steps=camp.max_steps if camp else None,
            campaign_cost_usd=camp.cost_used_usd if camp else None,
            campaign_max_cost_usd=camp.max_cost_usd if camp else None,
            message=message,
        )
        try:
            self.on_event(event)
        except Exception as exc:
            logger.warning("Worker on_event callback failed: %s", exc)

    def _resolve_middleware(
        self,
        task: TaskRecord,
        override: Optional[ArtifactMiddleware],
    ) -> ArtifactMiddleware:
        mw = override if override is not None else self.artifact_middleware
        if mw is not None:
            if mw.campaign_id != task.campaign_id:
                raise ValueError(
                    f"ArtifactMiddleware campaign_id {mw.campaign_id!r} "
                    f"does not match task campaign_id {task.campaign_id!r}"
                )
            if mw.task_id != task.id:
                raise ValueError(
                    f"ArtifactMiddleware task_id {mw.task_id!r} "
                    f"does not match task id {task.id!r}"
                )
            return mw
        if self.artifact_store is None:
            raise ValueError(
                "EphemeralWorker requires an active ArtifactMiddleware or ArtifactStore"
            )
        return ArtifactMiddleware(
            self.artifact_store,
            campaign_id=task.campaign_id,
            task_id=task.id,
        )

    def _resolve_budget_breaker(self) -> Optional[BudgetCircuitBreaker]:
        if self.budget_breaker is not None:
            return self.budget_breaker
        return getattr(self.llm, "budget_breaker", None)

    def _has_global_margin(
        self,
        breaker: Optional[BudgetCircuitBreaker],
        model_name: str,
    ) -> bool:
        if breaker is None:
            return True
        try:
            breaker.check_before_call(model=model_name)
            return True
        except BudgetExceededError:
            return False

    def _account_llm_call(
        self,
        *,
        breaker: Optional[BudgetCircuitBreaker],
        before_snap: Any,
        response: Any,
        fallback_model: str,
        count_step: bool,
        source: str,
    ) -> float:
        p_tok, c_tok = _extract_usage_tokens(getattr(response, "usage", None))
        model_name = str(getattr(response, "model", None) or fallback_model)
        if breaker is not None:
            after_snap = breaker.snapshot()
            if before_snap is not None and len(after_snap.record_ids) > len(
                before_snap.record_ids
            ):
                return max(0.0, after_snap.total_cost_usd - before_snap.total_cost_usd)
            rec = breaker.record_call(
                model=model_name,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                response=response,
                count_step=count_step,
                source=source,
            )
            return rec.cost_usd
        cost_usd, _ = estimate_call_cost(model_name, p_tok, c_tok, response=response)
        return cost_usd

    def _validate_artifact_id(
        self, campaign_id: str, artifact_id: Optional[str]
    ) -> Optional[str]:
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            return None
        record = self.db.get_artifact(artifact_id.strip())
        if record is None or record.campaign_id != campaign_id:
            return None
        return record.id

    def _sanitize_failed_attempts(
        self,
        task: TaskRecord,
        raw_attempts: Sequence[Any],
    ) -> list[FailedAttemptRecord]:
        sanitized: list[FailedAttemptRecord] = []
        for item in raw_attempts:
            if isinstance(item, FailedAttemptRecord):
                data: dict[str, Any] = item.model_dump()
            elif isinstance(item, dict):
                data = dict(item)
            else:
                continue
            host = _redact_clip(str(data.get("host") or task.host), 255) or task.host
            service = _redact_clip(str(data.get("service") or "tool"), 128) or "tool"
            technique = (
                _redact_clip(str(data.get("technique") or "unknown"), 200) or "unknown"
            )
            reason = (
                _redact_clip(str(data.get("reason") or "execution failed"), 1000)
                or "execution failed"
            )
            valid_art = self._validate_artifact_id(
                task.campaign_id, data.get("evidence_artifact_id")
            )
            sanitized.append(
                FailedAttemptRecord(
                    host=host,
                    service=service,
                    technique=technique,
                    reason=reason,
                    evidence_artifact_id=valid_art,
                )
            )
        return sanitized

    def _build_deterministic_failed_attempts(
        self,
        task: TaskRecord,
        step_trace: Sequence[_StepTraceEntry],
    ) -> list[FailedAttemptRecord]:
        attempts: list[FailedAttemptRecord] = []
        seen: set[tuple[str, str, str]] = set()
        for entry in step_trace:
            if entry.exit_code == 0 and not entry.tool_exception:
                continue
            raw_tech = entry.technique
            if entry.tool_name == "terminal" and raw_tech.lstrip().startswith("{"):
                try:
                    parsed = json.loads(raw_tech)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, dict) and parsed.get("command"):
                    raw_tech = str(parsed["command"])
            service = _redact_clip(entry.tool_name, 128) or "tool"
            technique = _redact_clip(raw_tech, 200) or "unknown"
            dedup_key = (task.host.lower(), service.lower(), technique.lower())
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            err_detail = entry.error_text or f"exit_code={entry.exit_code}"
            attempts.append(
                FailedAttemptRecord(
                    host=task.host,
                    service=service,
                    technique=technique,
                    reason=_redact_clip(err_detail, 1000) or "tool error",
                    evidence_artifact_id=self._validate_artifact_id(
                        task.campaign_id, entry.artifact_id
                    ),
                )
            )
        return attempts

    def _build_fallback_result(
        self,
        *,
        task: TaskRecord,
        status: WorkerStatus,
        stop_reason: str,
        step_trace: Sequence[_StepTraceEntry],
        steps_used: int,
        cost_used_usd: float,
        new_facts_count: int,
    ) -> WorkerResult:
        failed_attempts = self._build_deterministic_failed_attempts(task, step_trace)
        safe_reason = _redact_clip(stop_reason, 500) or status.value
        summary = _redact_clip(
            f"Task stopped ({status.value}): {safe_reason}. "
            f"Steps={steps_used}, new_facts={new_facts_count}, "
            f"failed_tool_steps={len(failed_attempts)}.",
            800,
        )
        return WorkerResult(
            status=status,
            summary=summary or f"Task stopped ({status.value}).",
            new_facts_count=max(0, new_facts_count),
            failed_attempts=failed_attempts,
            suggested_next_vectors=[],
            steps_used=max(0, steps_used),
            cost_used_usd=max(0.0, cost_used_usd),
        )

    def _parse_worker_result(
        self,
        *,
        task: TaskRecord,
        raw_content: str,
        forced_status: Optional[WorkerStatus],
        step_trace: Sequence[_StepTraceEntry],
        steps_used: int,
        cost_used_usd: float,
        new_facts_count: int,
        strict_json_only: bool,
    ) -> Optional[WorkerResult]:
        parsed = _extract_json_object(raw_content)
        if parsed is None:
            if strict_json_only:
                return None
            safe_summary = _redact_clip(raw_content, 800) or "Task completed."
            return WorkerResult(
                status=forced_status or WorkerStatus.COMPLETED,
                summary=safe_summary,
                new_facts_count=max(0, new_facts_count),
                failed_attempts=self._build_deterministic_failed_attempts(
                    task, step_trace
                ),
                suggested_next_vectors=[],
                steps_used=max(0, steps_used),
                cost_used_usd=max(0.0, cost_used_usd),
            )

        extra_keys = set(parsed.keys()) - _ALLOWED_RESULT_KEYS
        if extra_keys:
            return None

        raw_status = parsed.get("status")
        if forced_status is not None:
            effective_status = forced_status
        elif isinstance(raw_status, str):
            try:
                effective_status = WorkerStatus(raw_status)
            except ValueError:
                return None
        else:
            return None

        raw_summary = parsed.get("summary")
        if not isinstance(raw_summary, str) or not raw_summary.strip():
            return None
        safe_summary = _redact_clip(raw_summary, 800)

        raw_attempts = parsed.get("failed_attempts", [])
        if not isinstance(raw_attempts, list):
            return None
        sanitized_attempts = self._sanitize_failed_attempts(task, raw_attempts)

        raw_vectors = parsed.get("suggested_next_vectors", [])
        if not isinstance(raw_vectors, list):
            return None
        safe_vectors: list[str] = []
        for vec in raw_vectors:
            if not isinstance(vec, str):
                return None
            cleaned_vec = _redact_clip(vec, 300)
            if cleaned_vec:
                safe_vectors.append(cleaned_vec)
            if len(safe_vectors) >= 10:
                break

        try:
            return WorkerResult(
                status=effective_status,
                summary=safe_summary,
                new_facts_count=max(0, new_facts_count),
                failed_attempts=sanitized_attempts,
                suggested_next_vectors=safe_vectors,
                steps_used=max(0, steps_used),
                cost_used_usd=max(0.0, cost_used_usd),
            )
        except ValidationError:
            return None

    def _build_compact_trace(
        self,
        *,
        task: TaskRecord,
        status: WorkerStatus,
        stop_reason: str,
        step_trace: Sequence[_StepTraceEntry],
        new_facts_count: int,
    ) -> str:
        lines = [
            f"Task: {task.id} | Host: {task.host} | Phase: {task.phase.value}",
            f"Objective: {task.objective}",
            f"Forced Status: {status.value} | Reason: {_redact_clip(stop_reason, 300)}",
            f"New Facts Recorded: {new_facts_count}",
            "Step Trace:",
        ]
        for entry in step_trace[-20:]:
            art = f" artifact={entry.artifact_id}" if entry.artifact_id else ""
            err = f" err={_redact_clip(entry.error_text, 120)}" if entry.error_text else ""
            lines.append(
                f"  step={entry.step_number} tool={entry.tool_name} "
                f"exit={entry.exit_code} facts+={entry.new_facts_count}{art}{err}"
            )
        return truncate_to_token_budget("\n".join(lines), 1000)

    def _persist_outcome(
        self,
        *,
        task: TaskRecord,
        result: WorkerResult,
        stop_reason: str,
        run_steps: int,
        run_cost_usd: float,
        event_type: str = "worker_finished",
    ) -> TaskRecord:
        for fa in result.failed_attempts:
            self.db.record_failed_attempt(task.campaign_id, task.id, fa)

        safe_reason = _redact_clip(stop_reason, 500)
        last_error = (
            safe_reason if result.status is not WorkerStatus.COMPLETED else None
        )
        updated = self.state_machine.transition_task(
            task.id,
            TaskStatus(result.status.value),
            reason=safe_reason,
            result_summary=result.summary,
            last_error=last_error,
            delta_steps=run_steps,
            delta_cost_usd=run_cost_usd,
            payload=_redact_payload(
                {
                    "worker_status": result.status.value,
                    "steps_used": run_steps,
                    "cost_used_usd": run_cost_usd,
                    "new_facts_count": result.new_facts_count,
                    "failed_attempts_count": len(result.failed_attempts),
                }
            ),
        )
        self.db.append_task_event(
            task.campaign_id,
            task.id,
            event_type,
            from_status=updated.status,
            to_status=updated.status,
            reason=safe_reason,
            payload=_redact_payload(
                {
                    "worker_status": result.status.value,
                    "steps_used": run_steps,
                    "cost_used_usd": run_cost_usd,
                    "failed_attempts_count": len(result.failed_attempts),
                }
            ),
        )
        from .tui_state import CampaignEventType

        if updated.status is TaskStatus.STUCK:
            ui_type = CampaignEventType.TASK_STUCK
        elif updated.status is TaskStatus.EXHAUSTED:
            ui_type = CampaignEventType.TASK_EXHAUSTED
        else:
            ui_type = CampaignEventType.TASK_FINISHED
        self._emit_event(
            event_type=ui_type,
            task=updated,
            task_steps=run_steps,
            task_cost_usd=updated.cost_used_usd,
            message=safe_reason,
        )
        return updated

    def _handle_global_budget_exceeded(
        self,
        *,
        base_exc: BudgetExceededError,
        task: TaskRecord,
        step_trace: Sequence[_StepTraceEntry],
        run_steps: int,
        run_cost_usd: float,
        new_facts_count: int,
        transition_to_interrupted: bool,
    ) -> WorkerBudgetExceededError:
        safe_reason = _redact_clip(base_exc.reason, 500) or "budget_exceeded"
        fallback = self._build_fallback_result(
            task=task,
            status=WorkerStatus.INTERRUPTED,
            stop_reason=f"global_budget_exceeded: {safe_reason}",
            step_trace=step_trace,
            steps_used=run_steps,
            cost_used_usd=run_cost_usd,
            new_facts_count=new_facts_count,
        )
        for fa in fallback.failed_attempts:
            self.db.record_failed_attempt(task.campaign_id, task.id, fa)

        if transition_to_interrupted:
            updated = self.state_machine.transition_task(
                task.id,
                TaskStatus.INTERRUPTED,
                reason=f"budget_exceeded: {safe_reason}",
                result_summary=fallback.summary,
                last_error=safe_reason,
                delta_steps=run_steps,
                delta_cost_usd=run_cost_usd,
                payload=_redact_payload(
                    {
                        "limit_type": base_exc.limit_type,
                        "reason": safe_reason,
                        "steps_used": run_steps,
                        "cost_used_usd": run_cost_usd,
                    }
                ),
            )
        else:
            updated = task

        self.db.append_task_event(
            task.campaign_id,
            task.id,
            "budget_exceeded",
            from_status=updated.status,
            to_status=updated.status,
            reason=safe_reason,
            payload=_redact_payload(
                {
                    "limit_type": base_exc.limit_type,
                    "steps_used": run_steps,
                    "cost_used_usd": run_cost_usd,
                }
            ),
        )
        from .tui_state import CampaignEventType

        self._emit_event(
            event_type=CampaignEventType.BUDGET_EXCEEDED,
            task=updated,
            task_steps=run_steps,
            task_cost_usd=updated.cost_used_usd,
            message=safe_reason,
            campaign_status="budget_exceeded",
        )
        return WorkerBudgetExceededError(
            base_exc,
            task_id=task.id,
            campaign_id=task.campaign_id,
            worker_result=fallback,
            task_record=updated,
        )

    async def run(
        self,
        task: TaskRecord,
        *,
        initial_context: str = "",
        artifact_middleware: Optional[ArtifactMiddleware] = None,
    ) -> WorkerResult:
        """Execute ``task`` once in complete isolation and persist its ``WorkerResult``."""
        active_middleware = self._resolve_middleware(task, artifact_middleware)
        fresh = self.db.get_task(task.id)
        if fresh is None:
            raise TaskNotFoundError(f"Task not found: {task.id!r}")

        # Fail-closed profile enforcement BEFORE consuming an attempt or calling the LLM.
        artifact_tools: list[Tool] = (
            create_artifact_tools(active_middleware.store, campaign_id=fresh.campaign_id)
            if self.config.include_artifact_tools
            else []
        )
        if self.config.enforce_tool_profile:
            resolved_profile = resolve_profile_tools(
                fresh.tool_profile,
                self.tools,
                artifact_tools=artifact_tools,
            )
            tool_map: dict[str, Tool] = {t.name: t for t in resolved_profile.tools}
        else:
            tool_map = {t.name: t for t in self.tools if t.enabled}
            for art_tool in artifact_tools:
                tool_map.setdefault(art_tool.name, art_tool)
        active_tools = list(tool_map.values())

        global_breaker = self._resolve_budget_breaker()
        model_name = str(getattr(self.llm, "model", "") or "unknown")

        # Preserve retry attempts when an INTERRUPTED task hits an already-exhausted global breaker.
        if fresh.status is TaskStatus.INTERRUPTED and global_breaker is not None:
            try:
                global_breaker.check_before_call(model=model_name)
            except BudgetExceededError as exc:
                raise self._handle_global_budget_exceeded(
                    base_exc=exc,
                    task=fresh,
                    step_trace=(),
                    run_steps=0,
                    run_cost_usd=0.0,
                    new_facts_count=0,
                    transition_to_interrupted=False,
                ) from exc

        if fresh.status is TaskStatus.RUNNING:
            running_task = fresh
        else:
            running_task = self.state_machine.transition_task(
                fresh.id,
                TaskStatus.RUNNING,
                reason="worker_started",
            )

        self.db.append_task_event(
            running_task.campaign_id,
            running_task.id,
            "worker_started",
            from_status=fresh.status,
            to_status=TaskStatus.RUNNING,
            reason="worker_started",
            payload={"attempt": running_task.attempts, "max_steps": running_task.max_steps},
        )

        # Guarantee clean LLM memory/history on every task execution.
        clear_memory = getattr(self.llm, "clear_memory", None)
        if callable(clear_memory):
            clear_memory()

        initial_prompt = _build_initial_prompt(
            running_task,
            initial_context,
            self.config.max_initial_context_tokens,
        )
        messages: list[dict[str, Any]] = [{"role": "user", "content": initial_prompt}]

        # Build isolated tool map (already resolved fail-closed when enforce_tool_profile=True).
        executor = ToolExecutor(
            runtime=self.runtime,
            timeout=self.config.tool_timeout_sec,
            scope=self.scope,
            output_middleware=None,
        )

        stuck_cfg = (
            self.config.stuck_config
            if self.config.stuck_config is not None
            else StuckBreakerConfig(max_steps=running_task.max_steps)
        )
        stuck_breaker = StuckBreaker(stuck_cfg)

        initial_facts = _count_facts(self.fact_store)
        prev_facts = initial_facts
        initial_task_cost = running_task.cost_used_usd

        run_steps = 0
        run_cost_usd = 0.0
        step_trace: list[_StepTraceEntry] = []

        from .tui_state import CampaignEventType

        self._emit_event(
            event_type=CampaignEventType.TASK_DISPATCHED,
            task=running_task,
            task_steps=0,
            task_cost_usd=initial_task_cost,
            message=f"Worker started ({running_task.phase.value}/{running_task.tool_profile})",
        )

        forced_status: Optional[WorkerStatus] = None
        stop_reason = ""
        allow_closing_llm = False
        budget_warned = False

        while True:
            total_new_facts = max(0, _count_facts(self.fact_store) - initial_facts)

            # Level 1: Global campaign budget circuit breaker (fail-closed, zero extra calls).
            if global_breaker is not None:
                try:
                    global_breaker.check_before_call(model=model_name)
                except BudgetExceededError as exc:
                    raise self._handle_global_budget_exceeded(
                        base_exc=exc,
                        task=running_task,
                        step_trace=step_trace,
                        run_steps=run_steps,
                        run_cost_usd=run_cost_usd,
                        new_facts_count=total_new_facts,
                        transition_to_interrupted=True,
                    ) from exc

            # Level 2: Local task limits (max_steps per attempt, max_cost_usd cumulative).
            if run_steps >= running_task.max_steps:
                forced_status = WorkerStatus.FAILED
                stop_reason = f"local_max_steps_exceeded ({run_steps}/{running_task.max_steps})"
                allow_closing_llm = True
                break

            if initial_task_cost + run_cost_usd >= running_task.max_cost_usd:
                forced_status = WorkerStatus.FAILED
                stop_reason = (
                    f"local_max_cost_exceeded "
                    f"(${initial_task_cost + run_cost_usd:.6f}/${running_task.max_cost_usd:.6f})"
                )
                allow_closing_llm = False
                break

            before_snap = (
                global_breaker.snapshot() if global_breaker is not None else None
            )
            llm_messages = _compact_messages_for_llm(messages)
            try:
                response = await self.llm.generate(
                    system_prompt=_WORKER_SYSTEM_PROMPT,
                    messages=llm_messages,
                    tools=active_tools,
                )
            except BudgetExceededError as exc:
                if global_breaker is not None and before_snap is not None:
                    after_snap = global_breaker.snapshot()
                    if len(after_snap.record_ids) > len(before_snap.record_ids):
                        run_steps += max(0, after_snap.total_steps - before_snap.total_steps)
                        run_cost_usd += max(
                            0.0, after_snap.total_cost_usd - before_snap.total_cost_usd
                        )
                raise self._handle_global_budget_exceeded(
                    base_exc=exc,
                    task=running_task,
                    step_trace=step_trace,
                    run_steps=run_steps,
                    run_cost_usd=run_cost_usd,
                    new_facts_count=total_new_facts,
                    transition_to_interrupted=True,
                ) from exc

            try:
                call_cost = self._account_llm_call(
                    breaker=global_breaker,
                    before_snap=before_snap,
                    response=response,
                    fallback_model=model_name,
                    count_step=True,
                    source="worker",
                )
            except BudgetExceededError as exc:
                if global_breaker is not None and before_snap is not None:
                    after_snap = global_breaker.snapshot()
                    if len(after_snap.record_ids) > len(before_snap.record_ids):
                        run_steps += max(0, after_snap.total_steps - before_snap.total_steps)
                        run_cost_usd += max(
                            0.0, after_snap.total_cost_usd - before_snap.total_cost_usd
                        )
                raise self._handle_global_budget_exceeded(
                    base_exc=exc,
                    task=running_task,
                    step_trace=step_trace,
                    run_steps=run_steps,
                    run_cost_usd=run_cost_usd,
                    new_facts_count=total_new_facts,
                    transition_to_interrupted=True,
                ) from exc

            run_steps += 1
            run_cost_usd += call_cost
            p_tok, c_tok, is_est = _extract_or_estimate_tokens(
                response, _WORKER_SYSTEM_PROMPT, llm_messages
            )
            resp_model = str(getattr(response, "model", None) or model_name)
            self.db.append_task_event(
                running_task.campaign_id,
                running_task.id,
                "llm_call",
                from_status=TaskStatus.RUNNING,
                to_status=TaskStatus.RUNNING,
                reason=f"worker_step_{run_steps}",
                payload=_redact_payload(
                    {
                        "role": "worker",
                        "model": resp_model,
                        "prompt_tokens": p_tok,
                        "completion_tokens": c_tok,
                        "total_tokens": p_tok + c_tok,
                        "cost_usd": call_cost,
                        "step_number": run_steps,
                        "phase": running_task.phase.value,
                        "attempt": running_task.attempts,
                        "tokens_estimated": is_est,
                    }
                ),
            )
            from .tui_state import CampaignEventType

            self._emit_event(
                event_type=CampaignEventType.WORKER_STEP,
                task=running_task,
                task_steps=run_steps,
                task_cost_usd=initial_task_cost + run_cost_usd,
                message=f"Step {run_steps}/{running_task.max_steps}",
            )

            raw_calls = getattr(response, "tool_calls", None) or []
            content_text = str(getattr(response, "content", None) or "")
            finish_reason = str(getattr(response, "finish_reason", None) or "")

            if finish_reason == "error" or (not raw_calls and not content_text.strip()):
                forced_status = WorkerStatus.FAILED
                stop_reason = content_text.strip() or "empty_or_error_llm_response"
                allow_closing_llm = False
                break

            if not raw_calls:
                total_new_facts = max(0, _count_facts(self.fact_store) - initial_facts)
                parsed = self._parse_worker_result(
                    task=running_task,
                    raw_content=content_text,
                    forced_status=None,
                    step_trace=step_trace,
                    steps_used=run_steps,
                    cost_used_usd=run_cost_usd,
                    new_facts_count=total_new_facts,
                    strict_json_only=False,
                )
                if parsed is None:
                    result = self._build_fallback_result(
                        task=running_task,
                        status=WorkerStatus.COMPLETED,
                        stop_reason="natural_completion_fallback",
                        step_trace=step_trace,
                        steps_used=run_steps,
                        cost_used_usd=run_cost_usd,
                        new_facts_count=total_new_facts,
                    )
                else:
                    result = parsed
                self._persist_outcome(
                    task=running_task,
                    result=result,
                    stop_reason=result.summary,
                    run_steps=run_steps,
                    run_cost_usd=run_cost_usd,
                )
                return result

            parsed_calls = [
                _parse_tool_call(raw_call, idx)
                for idx, raw_call in enumerate(raw_calls)
            ]
            messages.append(
                {
                    "role": "assistant",
                    "content": content_text,
                    "tool_calls": [
                        _tool_call_to_llm_dict(cid, cname, cargs)
                        for cid, cname, cargs in parsed_calls
                    ],
                }
            )

            abort_reason: Optional[str] = None
            for call_id, tool_name, arguments in parsed_calls:
                tool = tool_map.get(tool_name)
                if tool is None:
                    raw_output = f"Error: Tool '{tool_name}' not found"
                    exec_success = False
                    tool_exception = True
                else:
                    exec_args = arguments
                    exec_timeout: Optional[int] = None
                    if tool_name == "terminal":
                        raw_req = (
                            arguments.get("timeout")
                            if isinstance(arguments, dict)
                            else None
                        )
                        if (
                            isinstance(raw_req, int)
                            and not isinstance(raw_req, bool)
                            and raw_req >= 1
                        ):
                            req_timeout = raw_req
                        else:
                            req_timeout = 90
                        effective_timeout = min(
                            req_timeout, self.config.tool_timeout_sec
                        )
                        exec_args = (
                            dict(arguments) if isinstance(arguments, dict) else {}
                        )
                        exec_args["timeout"] = effective_timeout
                        exec_timeout = effective_timeout + 5
                    exec_res = await executor.execute(
                        tool, exec_args, timeout=exec_timeout
                    )
                    exec_success = exec_res.success
                    tool_exception = not exec_res.success
                    raw_output = (
                        str(exec_res.result or "")
                        if exec_res.success
                        else f"Error: {exec_res.error or 'tool execution failed'}"
                    )

                exit_code = extract_exit_code(raw_output, success=exec_success)
                proc_res = active_middleware.process_output(
                    tool_name=tool_name or "unknown",
                    arguments=arguments,
                    output=raw_output,
                    exit_code=exit_code,
                    success=exec_success,
                    step_number=run_steps,
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call_id,
                        "content": proc_res.text,
                    }
                )

                current_facts = _count_facts(self.fact_store)
                step_new_facts = max(0, current_facts - prev_facts)
                prev_facts = current_facts

                art_id = proc_res.artifact.id if proc_res.artifact is not None else None
                art_sha = (
                    proc_res.artifact.sha256 if proc_res.artifact is not None else None
                )
                decision = stuck_breaker.record_step(
                    tool_name=tool_name or "unknown",
                    arguments=arguments,
                    exit_code=exit_code,
                    error_text=raw_output if (exit_code != 0 or tool_exception) else None,
                    tool_exception=tool_exception,
                    new_facts_count=step_new_facts,
                    new_artifact_id=art_id,
                    artifact_sha256=art_sha,
                    artifact_byte_size=proc_res.byte_size if art_id is not None else None,
                    step_number=run_steps,
                )

                technique_str = _redact_clip(
                    json.dumps(arguments, sort_keys=True, ensure_ascii=False), 200
                )
                call_sig = normalize_call_signature(tool_name or "unknown", arguments)
                self.db.append_task_event(
                    running_task.campaign_id,
                    running_task.id,
                    "tool_executed",
                    from_status=TaskStatus.RUNNING,
                    to_status=TaskStatus.RUNNING,
                    reason=_redact_clip(tool_name or "unknown", 100),
                    payload=_redact_payload(
                        {
                            "tool_name": tool_name or "unknown",
                            "host": running_task.host,
                            "technique": technique_str,
                            "call_signature": call_sig,
                            "exit_code": exit_code,
                            "step_number": run_steps,
                            "attempt": running_task.attempts,
                        }
                    ),
                )
                if proc_res.offloaded and proc_res.artifact is not None:
                    raw_bytes = proc_res.byte_size
                    preview_bytes = len(proc_res.text.encode("utf-8", errors="replace"))
                    self.db.append_task_event(
                        running_task.campaign_id,
                        running_task.id,
                        "artifact_offloaded",
                        from_status=TaskStatus.RUNNING,
                        to_status=TaskStatus.RUNNING,
                        reason=_redact_clip(proc_res.artifact.id, 128),
                        payload=_redact_payload(
                            {
                                "artifact_id": proc_res.artifact.id,
                                "tool_name": tool_name or "unknown",
                                "step_number": run_steps,
                                "raw_bytes": raw_bytes,
                                "preview_bytes": preview_bytes,
                                "bytes_saved": max(0, raw_bytes - preview_bytes),
                                "line_count": proc_res.line_count,
                            }
                        ),
                    )
                if tool_name in ("grep_artifact", "read_artifact_lines"):
                    self.db.append_task_event(
                        running_task.campaign_id,
                        running_task.id,
                        "artifact_excavated",
                        from_status=TaskStatus.RUNNING,
                        to_status=TaskStatus.RUNNING,
                        reason=_redact_clip(tool_name, 64),
                        payload=_redact_payload(
                            {
                                "tool_name": tool_name,
                                "artifact_id": str(arguments.get("artifact_id", ""))[:128],
                                "step_number": run_steps,
                                "success": exec_success,
                            }
                        ),
                    )
                step_trace.append(
                    _StepTraceEntry(
                        step_number=run_steps,
                        tool_name=tool_name or "unknown",
                        technique=technique_str,
                        exit_code=exit_code,
                        tool_exception=tool_exception,
                        error_text=(
                            _redact_clip(raw_output, 400)
                            if (exit_code != 0 or tool_exception)
                            else ""
                        ),
                        artifact_id=art_id,
                        new_facts_count=step_new_facts,
                    )
                )

                if decision.action is StuckAction.WARN:
                    if decision.system_message:
                        messages.append(
                            {"role": "system", "content": decision.system_message}
                        )
                    self.db.append_task_event(
                        running_task.campaign_id,
                        running_task.id,
                        "stuck_warn",
                        from_status=TaskStatus.RUNNING,
                        to_status=TaskStatus.RUNNING,
                        reason=_redact_clip(decision.reason, 400),
                        payload=_redact_payload(
                            {
                                "tool_name": tool_name,
                                "repeat_count": decision.repeat_count,
                                "consecutive_errors": decision.consecutive_errors,
                                "step_number": run_steps,
                            }
                        ),
                    )
                elif decision.action is StuckAction.NUDGE_PIVOT:
                    if decision.system_message:
                        messages.append(
                            {"role": "system", "content": decision.system_message}
                        )
                    self.db.append_task_event(
                        running_task.campaign_id,
                        running_task.id,
                        "stuck_nudge_pivot",
                        from_status=TaskStatus.RUNNING,
                        to_status=TaskStatus.RUNNING,
                        reason=_redact_clip(decision.reason, 400),
                        payload=_redact_payload(
                            {"step_number": run_steps, "max_steps": running_task.max_steps}
                        ),
                    )
                elif decision.action is StuckAction.ABORT_STUCK:
                    self.db.append_task_event(
                        running_task.campaign_id,
                        running_task.id,
                        "stuck_abort",
                        from_status=TaskStatus.RUNNING,
                        to_status=TaskStatus.RUNNING,
                        reason=_redact_clip(decision.reason, 400),
                        payload=_redact_payload(
                            {
                                "tool_name": tool_name,
                                "repeat_count": decision.repeat_count,
                                "consecutive_errors": decision.consecutive_errors,
                                "step_number": run_steps,
                            }
                        ),
                    )
                    abort_reason = decision.reason
                    break

            if abort_reason is not None:
                forced_status = WorkerStatus.STUCK
                stop_reason = abort_reason
                allow_closing_llm = True
                break

            if (
                not budget_warned
                and running_task.max_steps >= 5
                and (running_task.max_steps - run_steps) == 2
            ):
                budget_warned = True
                warn_msg = (
                    f"[BUDGET_WARNING] Only 2 steps remain "
                    f"({run_steps}/{running_task.max_steps}). Stop exploratory commands "
                    "now: call record_fact for any confirmed findings/services on your "
                    "next turn, then return your final JSON summary."
                )
                messages.append({"role": "system", "content": warn_msg})
                self.db.append_task_event(
                    running_task.campaign_id,
                    running_task.id,
                    "worker_budget_warning",
                    from_status=TaskStatus.RUNNING,
                    to_status=TaskStatus.RUNNING,
                    reason=_redact_clip(warn_msg, 400),
                    payload=_redact_payload(
                        {
                            "step_number": run_steps,
                            "max_steps": running_task.max_steps,
                            "steps_remaining": running_task.max_steps - run_steps,
                        }
                    ),
                )

        effective_status = forced_status or WorkerStatus.FAILED
        total_new_facts = max(0, _count_facts(self.fact_store) - initial_facts)

        result: Optional[WorkerResult] = None
        if allow_closing_llm and self._has_global_margin(global_breaker, model_name):
            compact_trace = self._build_compact_trace(
                task=running_task,
                status=effective_status,
                stop_reason=stop_reason,
                step_trace=step_trace,
                new_facts_count=total_new_facts,
            )
            before_close = (
                global_breaker.snapshot() if global_breaker is not None else None
            )
            try:
                close_kwargs: dict[str, Any] = {
                    "system_prompt": _CLOSING_SYSTEM_PROMPT,
                    "messages": [{"role": "user", "content": compact_trace}],
                    "tools": None,
                    "max_tokens": self.config.closing_max_tokens,
                }
                if _llm_supports_kwarg(self.llm.generate, "count_step"):
                    close_kwargs["count_step"] = False
                close_resp = await self.llm.generate(**close_kwargs)
                # Closing synthesis adds USD cost ONLY; steps_used stays equal to loop turns.
                close_cost = self._account_llm_call(
                    breaker=global_breaker,
                    before_snap=before_close,
                    response=close_resp,
                    fallback_model=model_name,
                    count_step=False,
                    source="worker_closing",
                )
                run_cost_usd += close_cost
                cp_tok, cc_tok, c_est = _extract_or_estimate_tokens(
                    close_resp,
                    _CLOSING_SYSTEM_PROMPT,
                    [{"role": "user", "content": compact_trace}],
                )
                c_model = str(getattr(close_resp, "model", None) or model_name)
                self.db.append_task_event(
                    running_task.campaign_id,
                    running_task.id,
                    "llm_call",
                    from_status=TaskStatus.RUNNING,
                    to_status=TaskStatus.RUNNING,
                    reason="worker_closing",
                    payload=_redact_payload(
                        {
                            "role": "worker_closing",
                            "model": c_model,
                            "prompt_tokens": cp_tok,
                            "completion_tokens": cc_tok,
                            "total_tokens": cp_tok + cc_tok,
                            "cost_usd": close_cost,
                            "step_number": run_steps,
                            "phase": running_task.phase.value,
                            "attempt": running_task.attempts,
                            "tokens_estimated": c_est,
                        }
                    ),
                )
                close_content = str(getattr(close_resp, "content", None) or "")
                result = self._parse_worker_result(
                    task=running_task,
                    raw_content=close_content,
                    forced_status=effective_status,
                    step_trace=step_trace,
                    steps_used=run_steps,
                    cost_used_usd=run_cost_usd,
                    new_facts_count=total_new_facts,
                    strict_json_only=True,
                )
            except Exception as exc:
                logger.warning(
                    "Closing synthesis failed for task %s (%s); using deterministic fallback",
                    running_task.id,
                    type(exc).__name__,
                )
                result = None

        if result is None:
            result = self._build_fallback_result(
                task=running_task,
                status=effective_status,
                stop_reason=stop_reason,
                step_trace=step_trace,
                steps_used=run_steps,
                cost_used_usd=run_cost_usd,
                new_facts_count=total_new_facts,
            )

        self._persist_outcome(
            task=running_task,
            result=result,
            stop_reason=stop_reason,
            run_steps=run_steps,
            run_cost_usd=run_cost_usd,
        )
        return result


__all__ = [
    "EphemeralWorker",
    "WorkerBudgetExceededError",
    "WorkerConfig",
    "count_tokens",
    "truncate_to_token_budget",
]
