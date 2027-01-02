"""Tool-less JSON Strategist planner with bounded self-repair and atomic DAG updates."""

from __future__ import annotations

import json
import logging
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import ValidationError

from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    estimate_call_cost,
)
from pentestagent.store.sqlite_store import redact_secrets_in_text

from .contracts import StrategistDecision, TaskRecord, TaskStatus
from .db import OrchestratorDB
from .profiles import UnknownToolProfileError, get_profile_spec
from .snapshot import estimate_tokens
from .state_machine import (
    TERMINAL_STATUSES,
    CampaignNotFoundError,
    DependencyCycleError,
    InvalidTransitionError,
    OrchestratorStateError,
    OrphanDependencyError,
    TaskStateMachine,
    is_valid_transition,
    validate_dag,
)

logger = logging.getLogger(__name__)

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)

_STRATEGIST_SYSTEM_PROMPT = (
    "You are the Blackwall Strategist planner. You have NO shell or tool access. "
    "Analyze the campaign blackboard snapshot and respond with ONLY a single strict "
    "JSON object matching StrategistDecision (no extra keys):\n"
    '{\n'
    '  "action": "dispatch" | "finish" | "abort",\n'
    '  "rationale": "<concise non-empty reason>",\n'
    '  "new_tasks": [  // 0..5 tasks; must be empty for finish/abort\n'
    '    {\n'
    '      "host": "<host>",\n'
    '      "phase": "recon"|"enum"|"web"|"ad"|"exploit"|"privesc"|"lateral"|"verify",\n'
    '      "tool_profile": "recon"|"enum"|"web"|"ad"|"exploit"|"privesc"|"lateral"|"verify",\n'
    '      "objective": "<single bounded objective>",\n'
    '      "acceptance_criteria": ["<verifiable criterion>"],\n'
    '      "depends_on": [],\n'
    '      "priority": 1..100,\n'
    '      "max_steps": 5..60,\n'
    '      "max_cost_usd": >0.0,\n'
    '      "max_attempts": 1..10\n'
    '    }\n'
    '  ],\n'
    '  "cancel_task_ids": [],\n'
    "  \"reprioritize\": {}  // task_id -> priority 1..100, disjoint from cancel_task_ids\n"
    "}\n"
    "Rules:\n"
    "- depends_on: ONLY exact existing task-... IDs in ## Tasks (no placeholders or same-batch refs; use priority).\n"
    "- `tool_profile` MUST be one of the 8 exact canonical names: "
    "recon, enum, web, ad, exploit, privesc, lateral, verify.\n"
    "- Respect Negative Memory (failed_attempts) and pivot away from dead-end vectors.\n"
    "- AD anti-lockout: if lockout threshold is unknown, NEVER test >1-2 passwords/user (avoid KDC_ERR_CLIENT_REVOKED).\n"
    "- Skip closed/unconfirmed ports absent from `## Confirmed Facts` (no dig/nslookup w/o 53; no web w/o 80/443).\n"
    '- Early finish: emit `"action": "finish"` once viable scope vectors are exhausted and findings consolidated.\n'
    "- Respect Runtime: no sudo, UDP/raw-socket, or listeners/daemons on <1024 if non-root; skip tools listed in Missing:.\n"
    "- No redundant verify: skip verify on [VERIFIED] findings or completed verify vectors; cover open HTTP/80 before finish.\n"
    "- Read Budget: literally; never call budget exhausted with >20% left.\n"
    "- Keep pending<=8: when pending>0 prefer reprioritize/cancel_task_ids over duplicates; cap follow-ups per endpoint at <=2.\n"
    "- Keep per-task `max_steps` tight: 8..12 for recon/enum/verify, 10..15 for web/ad/exploit."
)


class StrategistError(OrchestratorStateError):
    """Base error for Strategist planning failures."""


@dataclass(frozen=True)
class LLMCallTelemetry:
    """Immutable per-call token and cost telemetry recorded into ``task_events``."""

    role: str
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    cost_usd: float
    attempt: int
    step_number: Optional[int] = None
    phase: Optional[str] = None
    planner_cycle: Optional[int] = None
    tokens_estimated: bool = False

    def to_payload(self) -> dict[str, Any]:
        """Serialize telemetry into a JSON-safe ``task_events`` payload dictionary."""
        return {
            "role": self.role,
            "model": self.model,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "cost_usd": self.cost_usd,
            "attempt": self.attempt,
            "step_number": self.step_number,
            "phase": self.phase,
            "planner_cycle": self.planner_cycle,
            "tokens_estimated": self.tokens_estimated,
        }


class StrategistSchemaError(StrategistError):
    """Raised fail-closed when Strategist exhausts repair retries for invalid JSON/schema."""

    def __init__(
        self,
        message: str,
        *,
        attempts: int,
        errors: Sequence[str],
        last_raw_response: str,
        cost_used_usd: float = 0.0,
        llm_calls: int = 0,
        call_telemetry: Sequence[LLMCallTelemetry] = (),
    ) -> None:
        super().__init__(message)
        self.attempts = attempts
        self.errors = list(errors)
        self.last_raw_response = last_raw_response
        self.cost_used_usd = cost_used_usd
        self.llm_calls = llm_calls
        self.call_telemetry: tuple[LLMCallTelemetry, ...] = tuple(call_telemetry)


class StrategistOwnershipError(StrategistError):
    """Raised when cancel_task_ids or reprioritize references a missing or foreign task."""


class DuplicateTaskError(StrategistError):
    """Raised when a dispatched task duplicates an existing or same-batch pending task."""


class PendingQueueLimitError(StrategistError):
    """Raised when dispatching new tasks would exceed ``StrategistConfig.max_pending_tasks``."""


_OBJECTIVE_STOPWORDS: frozenset[str] = frozenset(
    {
        "the", "and", "for", "with", "from", "that", "this", "into", "onto",
        "host", "task", "check", "probe", "enumerate", "enum", "via", "all",
    }
)
_OBJ_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")


def _objective_token_set(text: str) -> frozenset[str]:
    tokens = {
        tok
        for tok in _OBJ_TOKEN_RE.findall(text.lower())
        if tok not in _OBJECTIVE_STOPWORDS
    }
    return frozenset(tokens)


def _objectives_are_near_duplicate(
    a: str, b: str, *, threshold: float = 0.65
) -> bool:
    norm_a = " ".join(a.lower().split())
    norm_b = " ".join(b.lower().split())
    if norm_a == norm_b:
        return True
    toks_a = _objective_token_set(norm_a)
    toks_b = _objective_token_set(norm_b)
    if len(toks_a) < 3 or len(toks_b) < 3:
        return False
    inter = len(toks_a & toks_b)
    union = len(toks_a | toks_b)
    return union > 0 and (inter / union) >= threshold


class StrategistBudgetExceededError(BudgetExceededError):
    """BudgetExceededError carrying partial Strategist usage incurred before the trip."""

    def __init__(
        self,
        base_exc: BudgetExceededError,
        *,
        cost_used_usd: float,
        llm_calls: int,
        call_telemetry: Sequence[LLMCallTelemetry] = (),
    ) -> None:
        super().__init__(
            limit_type=base_exc.limit_type,
            reason=base_exc.reason,
            snapshot=base_exc.snapshot,
        )
        self.cost_used_usd = cost_used_usd
        self.llm_calls = llm_calls
        self.call_telemetry: tuple[LLMCallTelemetry, ...] = tuple(call_telemetry)


@dataclass(frozen=True)
class StrategistConfig:
    """Configuration bounds for the Strategist planner."""

    max_repair_retries: int = 2
    max_tokens: int = 1200
    repair_state_errors: bool = False
    validate_tool_profiles: bool = False
    max_pending_tasks: Optional[int] = None
    deduplicate_pending_tasks: bool = True

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_repair_retries, bool)
            or not isinstance(self.max_repair_retries, int)
            or self.max_repair_retries < 0
        ):
            raise ValueError("max_repair_retries must be a non-negative integer")
        if (
            isinstance(self.max_tokens, bool)
            or not isinstance(self.max_tokens, int)
            or self.max_tokens < 1
        ):
            raise ValueError("max_tokens must be a positive integer")
        if not isinstance(self.repair_state_errors, bool):
            raise ValueError("repair_state_errors must be a boolean")
        if not isinstance(self.validate_tool_profiles, bool):
            raise ValueError("validate_tool_profiles must be a boolean")
        if self.max_pending_tasks is not None and (
            isinstance(self.max_pending_tasks, bool)
            or not isinstance(self.max_pending_tasks, int)
            or self.max_pending_tasks < 1
        ):
            raise ValueError("max_pending_tasks must be a positive integer or None")
        if not isinstance(self.deduplicate_pending_tasks, bool):
            raise ValueError("deduplicate_pending_tasks must be a boolean")


@dataclass(frozen=True)
class StrategistOutcome:
    """Result of one Strategist planning and atomic persistence cycle."""

    decision: StrategistDecision
    created_tasks: list[TaskRecord]
    cancelled_task_ids: list[str]
    reprioritized_tasks: list[TaskRecord]
    attempts_used: int
    cost_used_usd: float
    llm_calls: int
    call_telemetry: tuple[LLMCallTelemetry, ...] = ()


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_usage_tokens(usage: Any) -> tuple[int, int]:
    if not isinstance(usage, dict):
        return 0, 0
    raw_p = usage.get("prompt_tokens", 0)
    raw_c = usage.get("completion_tokens", 0)
    p = int(raw_p) if isinstance(raw_p, (int, float)) and not isinstance(raw_p, bool) else 0
    c = int(raw_c) if isinstance(raw_c, (int, float)) and not isinstance(raw_c, bool) else 0
    return max(0, p), max(0, c)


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
    p_est = estimate_tokens("\n".join(prompt_parts))
    c_est = estimate_tokens(str(getattr(response, "content", None) or ""))
    return p_est, c_est, True


def _extract_strict_json_object(raw_text: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    text = raw_text.strip()
    if not text:
        return None, "Empty response; expected a single JSON object."

    candidate = text
    fence_matches = list(_JSON_FENCE_RE.finditer(text))
    if fence_matches:
        if len(fence_matches) > 1:
            return None, "Multiple fenced JSON blocks found; return exactly one JSON object."
        candidate = fence_matches[0].group(1).strip()

    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError as exc:
        return None, f"Invalid JSON syntax: {exc.msg} (line {exc.lineno}, col {exc.colno})."

    if not isinstance(parsed, dict):
        return None, f"Expected a JSON object, got {type(parsed).__name__}."
    return parsed, None


class Strategist:
    """Tool-less planner that validates JSON decisions and mutates SQLite atomically."""

    def __init__(
        self,
        *,
        db: OrchestratorDB,
        llm: Any,
        state_machine: Optional[TaskStateMachine] = None,
        budget_breaker: Optional[BudgetCircuitBreaker] = None,
        config: Optional[StrategistConfig] = None,
    ) -> None:
        self.db = db
        self.llm = llm
        self.state_machine = state_machine if state_machine is not None else TaskStateMachine(db)
        self.budget_breaker = budget_breaker
        self.config = config if config is not None else StrategistConfig()
        self.last_call_telemetry: tuple[LLMCallTelemetry, ...] = ()

    def _resolve_budget_breaker(self) -> Optional[BudgetCircuitBreaker]:
        if self.budget_breaker is not None:
            return self.budget_breaker
        return getattr(self.llm, "budget_breaker", None)

    def _account_llm_call(
        self,
        *,
        breaker: Optional[BudgetCircuitBreaker],
        before_snap: Any,
        response: Any,
        fallback_model: str,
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
                count_step=True,
                source="strategist",
            )
            return rec.cost_usd
        cost_usd, _ = estimate_call_cost(model_name, p_tok, c_tok, response=response)
        return cost_usd

    async def decide(
        self,
        campaign_id: str,
        snapshot_text: str,
    ) -> tuple[StrategistDecision, int, float, int]:
        """Request and validate a ``StrategistDecision`` with bounded self-repair.

        Returns ``(decision, attempts_used, cost_used_usd, llm_calls)``.
        Raises ``StrategistSchemaError`` fail-closed after exhausting retries.
        """
        clear_memory = getattr(self.llm, "clear_memory", None)
        if callable(clear_memory):
            clear_memory()

        breaker = self._resolve_budget_breaker()
        model_name = str(getattr(self.llm, "model", "") or "unknown")
        max_attempts = 1 + self.config.max_repair_retries

        messages: list[dict[str, Any]] = [
            {
                "role": "user",
                "content": (
                    f"Campaign ID: {campaign_id}\n"
                    "Blackboard snapshot:\n\n"
                    f"{snapshot_text}\n\n"
                    "Return ONLY the StrategistDecision JSON object."
                ),
            }
        ]

        total_cost = 0.0
        llm_calls = 0
        errors: list[str] = []
        last_raw = ""
        telemetry: list[LLMCallTelemetry] = []
        self.last_call_telemetry = ()

        for attempt in range(1, max_attempts + 1):
            if breaker is not None:
                try:
                    breaker.check_before_call(model=model_name)
                except BudgetExceededError as exc:
                    self.last_call_telemetry = tuple(telemetry)
                    raise StrategistBudgetExceededError(
                        exc,
                        cost_used_usd=total_cost,
                        llm_calls=llm_calls,
                        call_telemetry=self.last_call_telemetry,
                    ) from exc

            before_snap = breaker.snapshot() if breaker is not None else None
            try:
                response = await self.llm.generate(
                    system_prompt=_STRATEGIST_SYSTEM_PROMPT,
                    messages=list(messages),
                    tools=None,
                    max_tokens=self.config.max_tokens,
                )
            except BudgetExceededError as exc:
                self.last_call_telemetry = tuple(telemetry)
                raise StrategistBudgetExceededError(
                    exc,
                    cost_used_usd=total_cost,
                    llm_calls=llm_calls,
                    call_telemetry=self.last_call_telemetry,
                ) from exc

            llm_calls += 1
            p_tok, c_tok, is_est = _extract_or_estimate_tokens(
                response, _STRATEGIST_SYSTEM_PROMPT, messages
            )
            resp_model = str(getattr(response, "model", None) or model_name)
            try:
                call_cost = self._account_llm_call(
                    breaker=breaker,
                    before_snap=before_snap,
                    response=response,
                    fallback_model=model_name,
                )
            except BudgetExceededError as exc:
                self.last_call_telemetry = tuple(telemetry)
                raise StrategistBudgetExceededError(
                    exc,
                    cost_used_usd=total_cost,
                    llm_calls=llm_calls,
                    call_telemetry=self.last_call_telemetry,
                ) from exc
            total_cost += call_cost
            telemetry.append(
                LLMCallTelemetry(
                    role="strategist",
                    model=resp_model,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    total_tokens=p_tok + c_tok,
                    cost_usd=call_cost,
                    attempt=attempt,
                    tokens_estimated=is_est,
                )
            )
            self.last_call_telemetry = tuple(telemetry)

            raw_content = str(getattr(response, "content", None) or "")
            finish_reason = str(getattr(response, "finish_reason", None) or "")
            last_raw = raw_content

            if finish_reason == "error":
                error_msg = f"LLM returned error finish_reason: {raw_content[:300]}"
            else:
                parsed, json_err = _extract_strict_json_object(raw_content)
                if json_err is not None or parsed is None:
                    error_msg = json_err or "Invalid JSON response."
                else:
                    try:
                        decision = StrategistDecision.model_validate(parsed)
                        return decision, attempt, total_cost, llm_calls
                    except ValidationError as exc:
                        error_msg = f"Schema validation failed: {exc}"

            errors.append(error_msg)
            if attempt < max_attempts:
                messages.append({"role": "assistant", "content": raw_content})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Your previous response was rejected (attempt {attempt}/{max_attempts}). "
                            f"Exact validation error:\n{error_msg}\n\n"
                            "Fix the error and respond with ONLY a valid StrategistDecision JSON object."
                        ),
                    }
                )

        raise StrategistSchemaError(
            f"Strategist failed schema validation after {max_attempts} attempts: {errors[-1]}",
            attempts=max_attempts,
            errors=errors,
            last_raw_response=last_raw,
            cost_used_usd=total_cost,
            llm_calls=llm_calls,
            call_telemetry=self.last_call_telemetry,
        )

    def apply_decision(
        self,
        campaign_id: str,
        decision: StrategistDecision,
        *,
        new_task_ids: Optional[Sequence[str]] = None,
    ) -> tuple[list[TaskRecord], list[str], list[TaskRecord]]:
        """Validate ownership/DAG rules and persist ``decision`` in one atomic transaction."""
        specs = list(decision.new_tasks)
        if new_task_ids is not None:
            if len(new_task_ids) != len(specs):
                raise ValueError("new_task_ids length must match decision.new_tasks length")
            resolved_ids = [str(tid) for tid in new_task_ids]
        else:
            resolved_ids = [f"task-{uuid.uuid4().hex}" for _ in specs]

        if len(set(resolved_ids)) != len(resolved_ids):
            raise ValueError("new_task_ids must be unique within the batch")
        for tid in resolved_ids:
            if not tid.strip():
                raise ValueError("new_task_ids must not contain empty values")

        safe_rationale = redact_secrets_in_text(decision.rationale)[:500]
        cancel_ids = list(decision.cancel_task_ids)
        cancel_set = set(cancel_ids)
        batch_id_set = set(resolved_ids)

        with self.db.transaction() as conn:
            campaign = self.db.get_campaign(campaign_id, conn=conn)
            if campaign is None:
                raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

            existing_tasks = self.db.list_tasks(campaign_id, limit=5000, conn=conn)
            existing_by_id: dict[str, TaskRecord] = {t.id: t for t in existing_tasks}

            # 1. Validate campaign ownership & transition legality for cancel_task_ids.
            for tid in cancel_ids:
                existing = existing_by_id.get(tid)
                if existing is None:
                    raise StrategistOwnershipError(
                        f"Cannot cancel task {tid!r}: not found in campaign {campaign_id!r}"
                    )
                if not is_valid_transition(existing.status, TaskStatus.CANCELLED):
                    raise InvalidTransitionError(
                        tid,
                        existing.status,
                        TaskStatus.CANCELLED,
                        reason="strategist cancellation not permitted from terminal status",
                    )

            # 2. Validate campaign ownership & non-terminal state for reprioritize.
            for tid in decision.reprioritize:
                existing = existing_by_id.get(tid)
                if existing is None:
                    raise StrategistOwnershipError(
                        f"Cannot reprioritize task {tid!r}: not found in campaign {campaign_id!r}"
                    )
                if existing.status in TERMINAL_STATUSES:
                    raise InvalidTransitionError(
                        tid,
                        existing.status,
                        existing.status,
                        reason="cannot reprioritize task in terminal status",
                    )

            # 3. Validate new_tasks tool profiles, deps, DAG, then queue cap & deduplication.
            if specs:
                if self.config.validate_tool_profiles:
                    for spec in specs:
                        get_profile_spec(spec.tool_profile)

                all_campaign_ids = set(existing_by_id.keys()) | batch_id_set
                external_deps = [
                    dep
                    for spec in specs
                    for dep in spec.depends_on
                    if dep not in all_campaign_ids
                ]
                dep_owners = self.db.get_task_campaigns_by_ids(external_deps, conn=conn)

                for tid, spec in zip(resolved_ids, specs, strict=True):
                    if tid in spec.depends_on:
                        raise DependencyCycleError([tid])

                    missing: list[str] = []
                    cross_campaign: list[str] = []
                    for dep in spec.depends_on:
                        if dep in cancel_set:
                            missing.append(dep)
                            continue
                        if dep in all_campaign_ids:
                            continue
                        owner = dep_owners.get(dep)
                        if owner is None:
                            missing.append(dep)
                        elif owner != campaign_id:
                            cross_campaign.append(dep)
                    if missing or cross_campaign:
                        raise OrphanDependencyError(
                            tid,
                            missing_dependencies=missing,
                            cross_campaign_dependencies=cross_campaign,
                        )

                full_graph: dict[str, list[str]] = {
                    t.id: list(t.depends_on) for t in existing_tasks
                }
                for tid, spec in zip(resolved_ids, specs, strict=True):
                    full_graph[tid] = list(spec.depends_on)
                validate_dag(full_graph)

                surviving_pending = [
                    t
                    for t in existing_tasks
                    if t.status is TaskStatus.PENDING and t.id not in cancel_set
                ]
                if (
                    self.config.max_pending_tasks is not None
                    and len(surviving_pending) + len(specs)
                    > self.config.max_pending_tasks
                ):
                    raise PendingQueueLimitError(
                        f"Pending queue limit exceeded: {len(surviving_pending)} surviving + "
                        f"{len(specs)} new > max_pending_tasks={self.config.max_pending_tasks}. "
                        "Cancel or reprioritize existing pending tasks instead of adding more."
                    )
                if self.config.deduplicate_pending_tasks:
                    seen_pending: list[tuple[str, str, str, str]] = [
                        (
                            t.id,
                            t.host.strip().lower(),
                            t.phase.value,
                            t.objective,
                        )
                        for t in surviving_pending
                    ]
                    for tid, spec in zip(resolved_ids, specs, strict=True):
                        norm_host = spec.host.strip().lower()
                        norm_phase = spec.phase.value
                        for other_id, other_host, other_phase, other_obj in seen_pending:
                            if (
                                other_host == norm_host
                                and other_phase == norm_phase
                                and _objectives_are_near_duplicate(
                                    spec.objective, other_obj
                                )
                            ):
                                raise DuplicateTaskError(
                                    f"Duplicate pending task on {spec.host} ({norm_phase}) "
                                    f"already queued as {other_id!r}; reprioritize or cancel "
                                    "it instead of dispatching a duplicate."
                                )
                        seen_pending.append((tid, norm_host, norm_phase, spec.objective))

            # 4. All validations passed — apply writes atomically on the same connection.
            now = _utc_now_iso()
            cancelled: list[str] = []
            for tid in cancel_ids:
                existing = existing_by_id[tid]
                self.db.update_task_state(
                    tid,
                    status=TaskStatus.CANCELLED,
                    attempts=existing.attempts,
                    steps_used=existing.steps_used,
                    cost_used_usd=existing.cost_used_usd,
                    result_summary=existing.result_summary,
                    last_error=f"cancelled_by_strategist: {safe_rationale}",
                    started_at=existing.started_at,
                    completed_at=now,
                    updated_at=now,
                    conn=conn,
                )
                self.db.append_task_event(
                    campaign_id,
                    tid,
                    "cancelled_by_strategist",
                    from_status=existing.status,
                    to_status=TaskStatus.CANCELLED,
                    reason=safe_rationale,
                    payload={"action": decision.action.value},
                    conn=conn,
                )
                cancelled.append(tid)

            reprioritized: list[TaskRecord] = []
            for tid, new_prio in decision.reprioritize.items():
                updated = self.db.update_task_priority(
                    tid,
                    new_prio,
                    reason=safe_rationale,
                    conn=conn,
                )
                reprioritized.append(updated)

            created: list[TaskRecord] = []
            for tid, spec in zip(resolved_ids, specs, strict=True):
                record = self.db.insert_task(
                    campaign_id,
                    spec,
                    task_id=tid,
                    status=TaskStatus.PENDING,
                    conn=conn,
                )
                self.db.append_task_event(
                    campaign_id,
                    tid,
                    "created",
                    from_status=None,
                    to_status=TaskStatus.PENDING,
                    reason="strategist_dispatch",
                    payload={
                        "depends_on": list(spec.depends_on),
                        "priority": spec.priority,
                        "rationale": safe_rationale,
                    },
                    conn=conn,
                )
                created.append(record)

            return created, cancelled, reprioritized

    async def plan_and_apply(
        self,
        campaign_id: str,
        snapshot_text: str,
        *,
        new_task_ids: Optional[Sequence[str]] = None,
    ) -> StrategistOutcome:
        """Call the planner LLM, validate strictly, and persist changes atomically."""
        if not self.config.repair_state_errors:
            decision, attempts_used, cost_used_usd, llm_calls = await self.decide(
                campaign_id, snapshot_text
            )
            created, cancelled, reprioritized = self.apply_decision(
                campaign_id, decision, new_task_ids=new_task_ids
            )
            return StrategistOutcome(
                decision=decision,
                created_tasks=created,
                cancelled_task_ids=cancelled,
                reprioritized_tasks=reprioritized,
                attempts_used=attempts_used,
                cost_used_usd=cost_used_usd,
                llm_calls=llm_calls,
                call_telemetry=self.last_call_telemetry,
            )

        clear_memory = getattr(self.llm, "clear_memory", None)
        if callable(clear_memory):
            clear_memory()

        breaker = self._resolve_budget_breaker()
        model_name = str(getattr(self.llm, "model", "") or "unknown")
        max_attempts = 1 + self.config.max_repair_retries

        messages: list[dict[str, Any]] = [
            {
                "role": "user",
                "content": (
                    f"Campaign ID: {campaign_id}\n"
                    "Blackboard snapshot:\n\n"
                    f"{snapshot_text}\n\n"
                    "Return ONLY the StrategistDecision JSON object."
                ),
            }
        ]

        total_cost = 0.0
        llm_calls = 0
        errors: list[str] = []
        last_raw = ""
        telemetry: list[LLMCallTelemetry] = []
        self.last_call_telemetry = ()
        last_state_exc: Optional[Exception] = None

        for attempt in range(1, max_attempts + 1):
            if breaker is not None:
                try:
                    breaker.check_before_call(model=model_name)
                except BudgetExceededError as exc:
                    self.last_call_telemetry = tuple(telemetry)
                    raise StrategistBudgetExceededError(
                        exc,
                        cost_used_usd=total_cost,
                        llm_calls=llm_calls,
                        call_telemetry=self.last_call_telemetry,
                    ) from exc

            before_snap = breaker.snapshot() if breaker is not None else None
            try:
                response = await self.llm.generate(
                    system_prompt=_STRATEGIST_SYSTEM_PROMPT,
                    messages=list(messages),
                    tools=None,
                    max_tokens=self.config.max_tokens,
                )
            except BudgetExceededError as exc:
                self.last_call_telemetry = tuple(telemetry)
                raise StrategistBudgetExceededError(
                    exc,
                    cost_used_usd=total_cost,
                    llm_calls=llm_calls,
                    call_telemetry=self.last_call_telemetry,
                ) from exc

            llm_calls += 1
            p_tok, c_tok, is_est = _extract_or_estimate_tokens(
                response, _STRATEGIST_SYSTEM_PROMPT, messages
            )
            resp_model = str(getattr(response, "model", None) or model_name)
            try:
                call_cost = self._account_llm_call(
                    breaker=breaker,
                    before_snap=before_snap,
                    response=response,
                    fallback_model=model_name,
                )
            except BudgetExceededError as exc:
                self.last_call_telemetry = tuple(telemetry)
                raise StrategistBudgetExceededError(
                    exc,
                    cost_used_usd=total_cost,
                    llm_calls=llm_calls,
                    call_telemetry=self.last_call_telemetry,
                ) from exc
            total_cost += call_cost
            telemetry.append(
                LLMCallTelemetry(
                    role="strategist",
                    model=resp_model,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    total_tokens=p_tok + c_tok,
                    cost_usd=call_cost,
                    attempt=attempt,
                    tokens_estimated=is_est,
                )
            )
            self.last_call_telemetry = tuple(telemetry)

            raw_content = str(getattr(response, "content", None) or "")
            finish_reason = str(getattr(response, "finish_reason", None) or "")
            last_raw = raw_content

            if finish_reason == "error":
                error_msg = f"LLM returned error finish_reason: {raw_content[:300]}"
                last_state_exc = None
            else:
                parsed, json_err = _extract_strict_json_object(raw_content)
                if json_err is not None or parsed is None:
                    error_msg = json_err or "Invalid JSON response."
                    last_state_exc = None
                else:
                    try:
                        decision = StrategistDecision.model_validate(parsed)
                    except ValidationError as exc:
                        error_msg = f"Schema validation failed: {exc}"
                        last_state_exc = None
                    else:
                        try:
                            created, cancelled, reprioritized = self.apply_decision(
                                campaign_id, decision, new_task_ids=new_task_ids
                            )
                            return StrategistOutcome(
                                decision=decision,
                                created_tasks=created,
                                cancelled_task_ids=cancelled,
                                reprioritized_tasks=reprioritized,
                                attempts_used=attempt,
                                cost_used_usd=total_cost,
                                llm_calls=llm_calls,
                                call_telemetry=self.last_call_telemetry,
                            )
                        except (
                            OrphanDependencyError,
                            DependencyCycleError,
                            StrategistOwnershipError,
                            InvalidTransitionError,
                            UnknownToolProfileError,
                            DuplicateTaskError,
                            PendingQueueLimitError,
                        ) as exc:
                            last_state_exc = exc
                            error_msg = (
                                f"Decision rejected against live campaign state: {exc}. "
                                "Remember: depends_on may ONLY reference exact existing task IDs "
                                "from `## Tasks` (use [] for new tasks in the same batch), and "
                                "tool_profile must be one of: recon, enum, web, ad, exploit, privesc, lateral, verify."
                            )

            errors.append(error_msg)
            if attempt < max_attempts:
                messages.append({"role": "assistant", "content": raw_content})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Your previous response was rejected (attempt {attempt}/{max_attempts}). "
                            f"Exact error:\n{error_msg}\n\n"
                            "Fix the error and respond with ONLY a valid StrategistDecision JSON object."
                        ),
                    }
                )

        if last_state_exc is not None:
            raise last_state_exc
        raise StrategistSchemaError(
            f"Strategist failed schema validation after {max_attempts} attempts: {errors[-1]}",
            attempts=max_attempts,
            errors=errors,
            last_raw_response=last_raw,
            cost_used_usd=total_cost,
            llm_calls=llm_calls,
            call_telemetry=self.last_call_telemetry,
        )


__all__ = [
    "DuplicateTaskError",
    "LLMCallTelemetry",
    "PendingQueueLimitError",
    "Strategist",
    "StrategistBudgetExceededError",
    "StrategistConfig",
    "StrategistError",
    "StrategistOutcome",
    "StrategistOwnershipError",
    "StrategistSchemaError",
]
