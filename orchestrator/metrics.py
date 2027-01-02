"""Read-only campaign metrics analyzer, benchmark Pydantic report, and exporters."""

from __future__ import annotations

import json
import logging
import math
import re
import sqlite3
from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Optional

from pydantic import Field

from pentestagent.store.sqlite_store import redact_secrets_in_text

from .contracts import OrchestratorModel, TaskStatus
from .db import DEFAULT_BUSY_TIMEOUT_MS, OrchestratorDB
from .state_machine import CampaignNotFoundError

logger = logging.getLogger(__name__)

_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
_TOKEN_FLAG_RE = re.compile(r"(?i)(--token(?:=|\s+))[^\s\"']+")
_WHITESPACE_RE = re.compile(r"\s+")

_HELPER_TOOLS: frozenset[str] = frozenset(
    {
        "grep_artifact",
        "read_artifact_lines",
        "record_fact",
        "query_facts",
    }
)
_LEGACY_MAX_INLINE_CHARS = 3500
_LEGACY_MAX_INLINE_LINES = 80
_WORKER_ROLES: frozenset[str] = frozenset({"worker", "worker_closing"})
_DEFAULT_HIGH_STUCK_RATE = 0.25
_DEFAULT_HIGH_FAILED_RATE = 0.25
_DEFAULT_HIGH_PENDING_RATIO = 0.30
_DEFAULT_HIGH_WORKER_P95_TOKENS = 12000.0
_DEFAULT_HIGH_STRATEGIST_P95_TOKENS = 3500.0
_VOLATILE_VECTOR_KEYS: frozenset[str] = frozenset({"timeout", "working_dir"})


def _redact_text(value: Any, *, max_len: int = 240) -> str:
    text = redact_secrets_in_text(str(value or ""))
    text = _BEARER_RE.sub(r"\1[REDACTED]", text)
    text = _TOKEN_FLAG_RE.sub(r"\1[REDACTED]", text)
    cleaned = _WHITESPACE_RE.sub(" ", text).strip()
    if len(cleaned) <= max_len:
        return cleaned
    if max_len <= 3:
        return cleaned[:max_len]
    return cleaned[: max_len - 3] + "..."


def _percentile(values: Sequence[int | float], p: float = 95.0) -> float:
    """Compute percentile via standard linear interpolation (zero numpy dependency)."""
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    clamped_p = min(100.0, max(0.0, float(p)))
    idx = (clamped_p / 100.0) * (len(ordered) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return ordered[lo]
    frac = idx - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


def _safe_int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    fval = float(value)
    if not math.isfinite(fval):
        return 0
    return max(0, int(fval))


def _safe_float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    fval = float(value)
    if not math.isfinite(fval):
        return 0.0
    return max(0.0, fval)


def _normalize_vector_text(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if text.startswith("{") or text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                norm_dict = {
                    str(k).strip().lower(): _WHITESPACE_RE.sub(" ", str(v)).strip().lower()
                    for k, v in sorted(parsed.items(), key=lambda kv: str(kv[0]).lower())
                    if str(k).strip().lower() not in _VOLATILE_VECTOR_KEYS
                }
                if len(norm_dict) == 1 and "command" in norm_dict:
                    return norm_dict["command"]
                return json.dumps(norm_dict, sort_keys=True, ensure_ascii=False)
        except json.JSONDecodeError:
            logger.debug("Technique string is not JSON; normalizing as plain text")
    return _WHITESPACE_RE.sub(" ", text).strip().lower()


def _vector_key(host: Any, service: Any, technique: Any) -> tuple[str, str, str]:
    return (
        _WHITESPACE_RE.sub(" ", str(host or "")).strip().lower(),
        _WHITESPACE_RE.sub(" ", str(service or "")).strip().lower(),
        _normalize_vector_text(technique),
    )


def _parse_payload(raw_json: Any) -> dict[str, Any]:
    if not raw_json:
        return {}
    try:
        parsed = json.loads(str(raw_json))
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


class RoleTokenStats(OrchestratorModel):
    """Per-role LLM token and cost distribution across a campaign."""

    role: str = Field(min_length=1)
    call_count: int = Field(ge=0)
    total_prompt_tokens: int = Field(ge=0)
    total_completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)
    avg_prompt_tokens: float = Field(ge=0.0)
    avg_completion_tokens: float = Field(ge=0.0)
    avg_total_tokens: float = Field(ge=0.0)
    p95_prompt_tokens: float = Field(ge=0.0)
    p95_completion_tokens: float = Field(ge=0.0)
    p95_total_tokens: float = Field(ge=0.0)
    max_total_tokens: int = Field(ge=0)
    total_cost_usd: float = Field(ge=0.0)
    estimated_calls_count: int = Field(ge=0)


class TaskOutcomeStats(OrchestratorModel):
    """Task lifecycle counts and closure rates."""

    total_tasks: int = Field(ge=0)
    counts_by_status: dict[str, int] = Field(default_factory=dict)
    completed_rate: float = Field(ge=0.0, le=1.0)
    stuck_rate: float = Field(ge=0.0, le=1.0)
    failed_rate: float = Field(ge=0.0, le=1.0)
    exhausted_rate: float = Field(ge=0.0, le=1.0)
    interrupted_rate: float = Field(ge=0.0, le=1.0)
    cancelled_rate: float = Field(ge=0.0, le=1.0)
    avg_attempts_per_task: float = Field(ge=0.0)
    avg_steps_per_task: float = Field(ge=0.0)
    executed_tasks: int = Field(default=0, ge=0)
    pending_tasks: int = Field(default=0, ge=0)
    executed_completed_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    executed_stuck_rate: float = Field(default=0.0, ge=0.0, le=1.0)
    executed_failed_rate: float = Field(default=0.0, ge=0.0, le=1.0)


class RepeatedVectorStats(OrchestratorModel):
    """Negative-memory effectiveness measuring repeated vectors after failures."""

    total_failed_attempts: int = Field(ge=0)
    unique_failed_vectors: int = Field(ge=0)
    post_failure_executions: int = Field(ge=0)
    repeated_vectors_count: int = Field(ge=0)
    repeated_vector_rate: float = Field(ge=0.0)
    repeated_examples: list[str] = Field(default_factory=list)


class ArtifactEfficiencyStats(OrchestratorModel):
    """Disk-offload savings and excavation utilization for ArtifactMiddleware."""

    total_artifacts: int = Field(ge=0)
    offloaded_count: int = Field(ge=0)
    total_raw_bytes: int = Field(ge=0)
    total_preview_bytes: int = Field(ge=0)
    bytes_saved: int = Field(ge=0)
    savings_ratio: float = Field(ge=0.0, le=1.0)
    grep_artifact_calls: int = Field(ge=0)
    read_artifact_lines_calls: int = Field(ge=0)
    total_excavations: int = Field(ge=0)
    excavations_per_offload: float = Field(ge=0.0)
    uses_estimated_preview_fallback: bool = False


class ColdResumeIntegrityStats(OrchestratorModel):
    """Cold-restart reconciliation metrics and completed-task non-reexecution check."""

    interrupted_events_count: int = Field(ge=0)
    reconciled_crash_count: int = Field(ge=0)
    reconciled_exhausted_count: int = Field(ge=0)
    resumed_tasks_count: int = Field(ge=0)
    completed_tasks_reexecuted: int = Field(ge=0)
    reexecuted_task_ids: list[str] = Field(default_factory=list)
    integrity_ok: bool = True


class CostBreakdownStats(OrchestratorModel):
    """Campaign spend decomposed by role and execution phase."""

    total_cost_usd: float = Field(ge=0.0)
    max_cost_usd: float = Field(ge=0.0)
    budget_utilization_ratio: float = Field(ge=0.0)
    by_role: dict[str, float] = Field(default_factory=dict)
    by_phase: dict[str, float] = Field(default_factory=dict)
    steps_by_phase: dict[str, int] = Field(default_factory=dict)
    worker_closing_cost_usd: float = Field(ge=0.0)
    uses_derived_role_fallback: bool = False


class CampaignBenchmarkReport(OrchestratorModel):
    """Structured benchmark report produced by ``CampaignMetricsAnalyzer``."""

    schema_version: int = Field(ge=1)
    campaign_id: str = Field(min_length=1)
    campaign_name: str = Field(min_length=1)
    campaign_status: str = Field(min_length=1)
    target_scope: list[str] = Field(default_factory=list)
    created_at: str = Field(min_length=1)
    updated_at: str = Field(min_length=1)
    completed_at: Optional[str] = None
    steps_used: int = Field(ge=0)
    max_steps: int = Field(ge=1)
    total_events_analyzed: int = Field(ge=0)
    worker_tokens: RoleTokenStats
    strategist_tokens: RoleTokenStats
    tasks: TaskOutcomeStats
    negative_memory: RepeatedVectorStats
    artifacts: ArtifactEfficiencyStats
    cold_resume: ColdResumeIntegrityStats
    costs: CostBreakdownStats
    health_warnings: list[str] = Field(default_factory=list)


def _compute_role_token_stats(role: str, rows: Sequence[dict[str, Any]]) -> RoleTokenStats:
    if not rows:
        return RoleTokenStats(
            role=role,
            call_count=0,
            total_prompt_tokens=0,
            total_completion_tokens=0,
            total_tokens=0,
            avg_prompt_tokens=0.0,
            avg_completion_tokens=0.0,
            avg_total_tokens=0.0,
            p95_prompt_tokens=0.0,
            p95_completion_tokens=0.0,
            p95_total_tokens=0.0,
            max_total_tokens=0,
            total_cost_usd=0.0,
            estimated_calls_count=0,
        )

    prompts = [_safe_int(r.get("prompt_tokens", 0)) for r in rows]
    completions = [_safe_int(r.get("completion_tokens", 0)) for r in rows]
    totals = [
        _safe_int(r.get("total_tokens", p + c)) if "total_tokens" in r else p + c
        for r, p, c in zip(rows, prompts, completions, strict=True)
    ]
    costs = [_safe_float(r.get("cost_usd", 0.0)) for r in rows]
    est_count = sum(1 for r in rows if bool(r.get("tokens_estimated", False)))
    n = len(rows)

    return RoleTokenStats(
        role=role,
        call_count=n,
        total_prompt_tokens=sum(prompts),
        total_completion_tokens=sum(completions),
        total_tokens=sum(totals),
        avg_prompt_tokens=float(sum(prompts)) / n,
        avg_completion_tokens=float(sum(completions)) / n,
        avg_total_tokens=float(sum(totals)) / n,
        p95_prompt_tokens=_percentile(prompts, 95.0),
        p95_completion_tokens=_percentile(completions, 95.0),
        p95_total_tokens=_percentile(totals, 95.0),
        max_total_tokens=max(totals),
        total_cost_usd=float(sum(costs)),
        estimated_calls_count=est_count,
    )


def _compute_task_stats(tasks: Sequence[sqlite3.Row]) -> TaskOutcomeStats:
    counts: dict[str, int] = {status.value: 0 for status in TaskStatus}
    total = len(tasks)
    attempts_sum = 0
    steps_sum = 0

    for row in tasks:
        status_str = str(row["status"])
        counts[status_str] = counts.get(status_str, 0) + 1
        attempts_sum += _safe_int(row["attempts"])
        steps_sum += _safe_int(row["steps_used"])

    denom = float(total) if total > 0 else 1.0
    pending_cnt = counts.get("pending", 0)
    executed_cnt = (
        counts.get("completed", 0)
        + counts.get("failed", 0)
        + counts.get("stuck", 0)
        + counts.get("exhausted", 0)
        + counts.get("interrupted", 0)
    )
    exec_denom = float(executed_cnt) if executed_cnt > 0 else 1.0
    return TaskOutcomeStats(
        total_tasks=total,
        counts_by_status=counts,
        completed_rate=counts.get("completed", 0) / denom if total > 0 else 0.0,
        stuck_rate=counts.get("stuck", 0) / denom if total > 0 else 0.0,
        failed_rate=counts.get("failed", 0) / denom if total > 0 else 0.0,
        exhausted_rate=counts.get("exhausted", 0) / denom if total > 0 else 0.0,
        interrupted_rate=counts.get("interrupted", 0) / denom if total > 0 else 0.0,
        cancelled_rate=counts.get("cancelled", 0) / denom if total > 0 else 0.0,
        avg_attempts_per_task=(attempts_sum / denom) if total > 0 else 0.0,
        avg_steps_per_task=(steps_sum / denom) if total > 0 else 0.0,
        executed_tasks=executed_cnt,
        pending_tasks=pending_cnt,
        executed_completed_rate=(
            counts.get("completed", 0) / exec_denom if executed_cnt > 0 else 0.0
        ),
        executed_stuck_rate=(
            counts.get("stuck", 0) / exec_denom if executed_cnt > 0 else 0.0
        ),
        executed_failed_rate=(
            counts.get("failed", 0) / exec_denom if executed_cnt > 0 else 0.0
        ),
    )


def _compute_repeated_vector_stats(
    failed_rows: Sequence[sqlite3.Row],
    event_rows: Sequence[sqlite3.Row],
) -> RepeatedVectorStats:
    total_failed = len(failed_rows)
    if total_failed == 0:
        return RepeatedVectorStats(
            total_failed_attempts=0,
            unique_failed_vectors=0,
            post_failure_executions=0,
            repeated_vectors_count=0,
            repeated_vector_rate=0.0,
            repeated_examples=[],
        )

    # Track earliest failure timestamp and owning task for every normalized vector.
    first_failure_by_vec: dict[tuple[str, str, str], tuple[str, str]] = {}
    earliest_global_ts: Optional[str] = None
    cross_task_failed_repeats: list[tuple[str, tuple[str, str, str]]] = []
    task_seen_vectors: set[tuple[str, tuple[str, str, str]]] = set()

    for row in failed_rows:
        tid = str(row["task_id"])
        created_at = str(row["created_at"])
        vkey = _vector_key(row["host"], row["service"], row["technique"])
        if earliest_global_ts is None or created_at < earliest_global_ts:
            earliest_global_ts = created_at

        existing = first_failure_by_vec.get(vkey)
        if existing is None:
            first_failure_by_vec[vkey] = (created_at, tid)
        elif existing[1] != tid:
            # Count distinct (task_id, vector) cross-task re-failures once.
            pair = (tid, vkey)
            if pair not in task_seen_vectors:
                task_seen_vectors.add(pair)
                cross_task_failed_repeats.append((tid, vkey))

    unique_vectors = len(first_failure_by_vec)

    # Inspect post-failure tool_executed events (excluding helper tools).
    post_failure_execs = 0
    matched_repeat_pairs: set[tuple[str, tuple[str, str, str]]] = set()
    examples: list[str] = []

    for ev in event_rows:
        if str(ev["event_type"]) != "tool_executed":
            continue
        payload = _parse_payload(ev["payload_json"])
        tool_name = str(payload.get("tool_name", "")).strip()
        if tool_name in _HELPER_TOOLS:
            continue
        ev_ts = str(ev["created_at"])
        if earliest_global_ts is None or ev_ts < earliest_global_ts:
            continue

        ev_tid = str(ev["task_id"])
        host = payload.get("host", "")
        technique = payload.get("technique", "")
        vkey = _vector_key(host, tool_name, technique)

        # Only executions in a different task (or strictly after earliest failure)
        # qualify for the post-negative-memory denominator.
        first_fail = first_failure_by_vec.get(vkey)
        if first_fail is not None and first_fail[1] == ev_tid:
            continue

        post_failure_execs += 1
        if first_fail is not None and ev_ts >= first_fail[0] and first_fail[1] != ev_tid:
            pair = (ev_tid, vkey)
            if pair not in matched_repeat_pairs:
                matched_repeat_pairs.add(pair)
                if len(examples) < 10:
                    examples.append(
                        _redact_text(
                            f"task={ev_tid} host={vkey[0]} svc={vkey[1]} tech={vkey[2]}",
                            max_len=180,
                        )
                    )

    # Merge cross-task failed_attempts repeats not already matched by tool_executed.
    for tid, vkey in cross_task_failed_repeats:
        pair = (tid, vkey)
        if pair not in matched_repeat_pairs:
            matched_repeat_pairs.add(pair)
            if len(examples) < 10:
                examples.append(
                    _redact_text(
                        f"task={tid} host={vkey[0]} svc={vkey[1]} tech={vkey[2]}",
                        max_len=180,
                    )
                )

    repeated_count = len(matched_repeat_pairs)
    denominator = post_failure_execs if post_failure_execs > 0 else total_failed
    rate = float(repeated_count) / float(denominator) if denominator > 0 else 0.0

    return RepeatedVectorStats(
        total_failed_attempts=total_failed,
        unique_failed_vectors=unique_vectors,
        post_failure_executions=post_failure_execs,
        repeated_vectors_count=repeated_count,
        repeated_vector_rate=rate,
        repeated_examples=examples,
    )


def _compute_artifact_stats(
    artifact_rows: Sequence[sqlite3.Row],
    event_rows: Sequence[sqlite3.Row],
) -> ArtifactEfficiencyStats:
    total_artifacts = len(artifact_rows)
    offload_events: list[dict[str, Any]] = []
    grep_calls = 0
    read_calls = 0

    for ev in event_rows:
        ev_type = str(ev["event_type"])
        if ev_type == "artifact_offloaded":
            offload_events.append(_parse_payload(ev["payload_json"]))
        elif ev_type == "artifact_excavated":
            payload = _parse_payload(ev["payload_json"])
            tool_name = str(payload.get("tool_name", "")).strip()
            if tool_name == "grep_artifact":
                grep_calls += 1
            elif tool_name == "read_artifact_lines":
                read_calls += 1

    uses_fallback = False
    if offload_events:
        offloaded_count = len(offload_events)
        raw_bytes = sum(_safe_int(p.get("raw_bytes", 0)) for p in offload_events)
        preview_bytes = sum(_safe_int(p.get("preview_bytes", 0)) for p in offload_events)
        bytes_saved = sum(
            _safe_int(
                p.get(
                    "bytes_saved",
                    max(
                        0,
                        _safe_int(p.get("raw_bytes", 0))
                        - _safe_int(p.get("preview_bytes", 0)),
                    ),
                )
            )
            for p in offload_events
        )
    elif total_artifacts > 0:
        uses_fallback = True
        offloaded_count = 0
        raw_bytes = 0
        preview_bytes = 0
        bytes_saved = 0
        for row in artifact_rows:
            bsize = _safe_int(row["byte_size"])
            lcount = _safe_int(row["line_count"])
            if bsize > _LEGACY_MAX_INLINE_CHARS or lcount > _LEGACY_MAX_INLINE_LINES:
                offloaded_count += 1
                raw_bytes += bsize
                est_preview = min(bsize, _LEGACY_MAX_INLINE_CHARS)
                preview_bytes += est_preview
                bytes_saved += max(0, bsize - est_preview)
    else:
        offloaded_count = 0
        raw_bytes = 0
        preview_bytes = 0
        bytes_saved = 0

    total_excavations = grep_calls + read_calls
    savings_ratio = (float(bytes_saved) / float(raw_bytes)) if raw_bytes > 0 else 0.0
    excavations_per_offload = (
        (float(total_excavations) / float(offloaded_count))
        if offloaded_count > 0
        else 0.0
    )

    return ArtifactEfficiencyStats(
        total_artifacts=total_artifacts,
        offloaded_count=offloaded_count,
        total_raw_bytes=raw_bytes,
        total_preview_bytes=preview_bytes,
        bytes_saved=bytes_saved,
        savings_ratio=min(1.0, max(0.0, savings_ratio)),
        grep_artifact_calls=grep_calls,
        read_artifact_lines_calls=read_calls,
        total_excavations=total_excavations,
        excavations_per_offload=excavations_per_offload,
        uses_estimated_preview_fallback=uses_fallback,
    )


def _compute_cold_resume_stats(
    event_rows: Sequence[sqlite3.Row],
) -> ColdResumeIntegrityStats:
    interrupted_events = 0
    reconciled_crash = 0
    reconciled_exhausted = 0
    interrupted_tasks: set[str] = set()
    resumed_tasks: set[str] = set()
    completed_tasks: set[str] = set()
    reexecuted_ids: list[str] = []
    reexecuted_set: set[str] = set()

    for ev in event_rows:
        tid = str(ev["task_id"])
        ev_type = str(ev["event_type"])
        from_status = None if ev["from_status"] is None else str(ev["from_status"])
        to_status = None if ev["to_status"] is None else str(ev["to_status"])
        payload = _parse_payload(ev["payload_json"])

        if ev_type == "reconciled_crash":
            reconciled_crash += 1
            interrupted_events += 1
            interrupted_tasks.add(tid)
        elif ev_type == "reconciled_crash_exhausted":
            reconciled_exhausted += 1
            interrupted_events += 1
        elif to_status == TaskStatus.INTERRUPTED.value:
            interrupted_events += 1
            interrupted_tasks.add(tid)

        is_worker_start = ev_type == "worker_started" or (
            to_status == TaskStatus.RUNNING.value and from_status != TaskStatus.RUNNING.value
        )
        is_worker_llm = (
            ev_type == "llm_call" and str(payload.get("role", "")) in _WORKER_ROLES
        )

        if tid in completed_tasks and (is_worker_start or is_worker_llm):
            if tid not in reexecuted_set:
                reexecuted_set.add(tid)
                reexecuted_ids.append(tid)

        if tid in interrupted_tasks and (
            is_worker_start
            or (
                from_status == TaskStatus.INTERRUPTED.value
                and to_status == TaskStatus.RUNNING.value
            )
        ):
            resumed_tasks.add(tid)

        if to_status == TaskStatus.COMPLETED.value:
            completed_tasks.add(tid)

    return ColdResumeIntegrityStats(
        interrupted_events_count=interrupted_events,
        reconciled_crash_count=reconciled_crash,
        reconciled_exhausted_count=reconciled_exhausted,
        resumed_tasks_count=len(resumed_tasks),
        completed_tasks_reexecuted=len(reexecuted_ids),
        reexecuted_task_ids=reexecuted_ids,
        integrity_ok=len(reexecuted_ids) == 0,
    )


def _compute_cost_stats(
    campaign_row: sqlite3.Row,
    tasks: Sequence[sqlite3.Row],
    worker_tokens: RoleTokenStats,
    strategist_tokens: RoleTokenStats,
    worker_closing_cost: float,
) -> CostBreakdownStats:
    total_cost = _safe_float(campaign_row["cost_used_usd"])
    max_cost = _safe_float(campaign_row["max_cost_usd"])
    utilization = (total_cost / max_cost) if max_cost > 0.0 else 0.0

    by_phase: dict[str, float] = defaultdict(float)
    steps_by_phase: dict[str, int] = defaultdict(int)
    task_cost_sum = 0.0

    for row in tasks:
        phase = str(row["phase"])
        t_cost = _safe_float(row["cost_used_usd"])
        t_steps = _safe_int(row["steps_used"])
        by_phase[phase] += t_cost
        steps_by_phase[phase] += t_steps
        task_cost_sum += t_cost

    has_llm_telemetry = (worker_tokens.call_count + strategist_tokens.call_count) > 0
    if has_llm_telemetry:
        by_role = {
            "strategist": float(strategist_tokens.total_cost_usd),
            "worker": float(worker_tokens.total_cost_usd),
        }
        uses_fallback = False
    else:
        by_role = {
            "worker": float(task_cost_sum),
            "strategist": float(max(0.0, total_cost - task_cost_sum)),
        }
        uses_fallback = True

    return CostBreakdownStats(
        total_cost_usd=total_cost,
        max_cost_usd=max_cost,
        budget_utilization_ratio=utilization,
        by_role=by_role,
        by_phase={k: float(v) for k, v in sorted(by_phase.items())},
        steps_by_phase={k: int(v) for k, v in sorted(steps_by_phase.items())},
        worker_closing_cost_usd=float(worker_closing_cost),
        uses_derived_role_fallback=uses_fallback,
    )


def _build_health_warnings(
    *,
    worker_tokens: RoleTokenStats,
    strategist_tokens: RoleTokenStats,
    tasks: TaskOutcomeStats,
    negative_memory: RepeatedVectorStats,
    artifacts: ArtifactEfficiencyStats,
    cold_resume: ColdResumeIntegrityStats,
) -> list[str]:
    warnings: list[str] = []
    if not cold_resume.integrity_ok:
        warnings.append(
            f"CRITICAL: {cold_resume.completed_tasks_reexecuted} completed task(s) "
            f"re-executed: {', '.join(cold_resume.reexecuted_task_ids)}."
        )
    if negative_memory.repeated_vector_rate > 0.0:
        warnings.append(
            f"Repeated vector rate is {negative_memory.repeated_vector_rate * 100:.1f}% "
            f"({negative_memory.repeated_vectors_count} repeat(s) after failed_attempts; target 0%)."
        )
    if tasks.stuck_rate > _DEFAULT_HIGH_STUCK_RATE or (
        tasks.executed_tasks > 0 and tasks.executed_stuck_rate > _DEFAULT_HIGH_STUCK_RATE
    ):
        warnings.append(
            f"High stuck task rate (total={tasks.stuck_rate * 100:.1f}%, "
            f"executed={tasks.executed_stuck_rate * 100:.1f}%); "
            "review StuckBreakerConfig thresholds and task acceptance criteria."
        )
    if (
        tasks.executed_tasks >= 4
        and tasks.executed_failed_rate > _DEFAULT_HIGH_FAILED_RATE
    ):
        warnings.append(
            f"High failed task rate ({tasks.executed_failed_rate * 100:.1f}% of "
            f"{tasks.executed_tasks} executed); review local_max_steps and tool errors."
        )
    if (
        tasks.total_tasks >= 10
        and (tasks.pending_tasks / tasks.total_tasks) > _DEFAULT_HIGH_PENDING_RATIO
    ):
        warnings.append(
            f"Pending queue bloat: {tasks.pending_tasks}/{tasks.total_tasks} tasks "
            f"({(tasks.pending_tasks / tasks.total_tasks) * 100:.1f}%) left pending; "
            "tighten max_pending_tasks and task deduplication."
        )
    if worker_tokens.p95_total_tokens > _DEFAULT_HIGH_WORKER_P95_TOKENS:
        warnings.append(
            f"Worker p95 tokens ({worker_tokens.p95_total_tokens:.0f}) exceed "
            f"{_DEFAULT_HIGH_WORKER_P95_TOKENS:.0f}; tighten ArtifactPolicy inline limits."
        )
    if strategist_tokens.p95_total_tokens > _DEFAULT_HIGH_STRATEGIST_P95_TOKENS:
        warnings.append(
            f"Strategist p95 tokens ({strategist_tokens.p95_total_tokens:.0f}) exceed "
            f"{_DEFAULT_HIGH_STRATEGIST_P95_TOKENS:.0f}; tighten STRATEGIST_QUOTAS."
        )
    if artifacts.offloaded_count > 0 and artifacts.total_excavations == 0:
        warnings.append(
            "Artifacts were offloaded but never excavated via grep_artifact/read_artifact_lines; "
            "verify preview hints and worker prompt guidance."
        )
    return warnings


class CampaignMetricsAnalyzer:
    """Strictly read-only SQLite analyzer generating ``CampaignBenchmarkReport``."""

    def __init__(
        self,
        db: OrchestratorDB | Path | str,
        *,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        self.db_path = db.db_path if isinstance(db, OrchestratorDB) else Path(db)
        self.busy_timeout_ms = busy_timeout_ms

    def _connect_readonly(self) -> sqlite3.Connection:
        if not self.db_path.exists():
            raise CampaignNotFoundError(
                f"Campaign database not found: {str(self.db_path)!r}"
            )
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        timeout_sec = max(1.0, self.busy_timeout_ms / 1000.0)
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=timeout_sec,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            conn.execute("PRAGMA query_only=ON")
            return conn
        except sqlite3.Error:
            conn.close()
            raise

    def analyze(self, campaign_id: str) -> CampaignBenchmarkReport:
        """Read all rows for ``campaign_id`` in read-only mode and compute KPIs."""
        if not isinstance(campaign_id, str) or not campaign_id.strip():
            raise ValueError("campaign_id must be a non-empty string")

        conn = self._connect_readonly()
        try:
            try:
                ver_row = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) AS version FROM orchestrator_schema_migrations"
                ).fetchone()
                schema_version = int(ver_row["version"]) if ver_row is not None else 1

                campaign_row = conn.execute(
                    """
                    SELECT id, name, objective, target_scope_json, status,
                           max_cost_usd, cost_used_usd, max_steps, steps_used,
                           created_at, updated_at, completed_at
                    FROM campaigns
                    WHERE id = ?
                    """,
                    (campaign_id,),
                ).fetchone()
            except sqlite3.OperationalError as exc:
                raise CampaignNotFoundError(
                    f"Orchestrator schema unavailable for campaign {campaign_id!r}: {exc}"
                ) from exc

            if campaign_row is None:
                raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

            task_rows = conn.execute(
                """
                SELECT id, phase, status, attempts, steps_used, cost_used_usd
                FROM tasks
                WHERE campaign_id = ?
                ORDER BY created_at ASC, id ASC
                """,
                (campaign_id,),
            ).fetchall()

            artifact_rows = conn.execute(
                """
                SELECT id, task_id, step_number, tool_name, byte_size, line_count
                FROM artifacts
                WHERE campaign_id = ?
                ORDER BY created_at ASC, id ASC
                """,
                (campaign_id,),
            ).fetchall()

            failed_rows = conn.execute(
                """
                SELECT id, task_id, host, service, technique, reason, created_at
                FROM failed_attempts
                WHERE campaign_id = ?
                ORDER BY created_at ASC, id ASC
                """,
                (campaign_id,),
            ).fetchall()

            event_rows = conn.execute(
                """
                SELECT id, task_id, event_type, from_status, to_status,
                       reason, payload_json, created_at
                FROM task_events
                WHERE campaign_id = ?
                ORDER BY id ASC
                """,
                (campaign_id,),
            ).fetchall()
        finally:
            conn.close()

        worker_llm_payloads: list[dict[str, Any]] = []
        strategist_llm_payloads: list[dict[str, Any]] = []
        worker_closing_cost = 0.0

        for ev in event_rows:
            if str(ev["event_type"]) != "llm_call":
                continue
            payload = _parse_payload(ev["payload_json"])
            role = str(payload.get("role", ""))
            if role in _WORKER_ROLES:
                worker_llm_payloads.append(payload)
                if role == "worker_closing":
                    worker_closing_cost += _safe_float(payload.get("cost_usd", 0.0))
            elif role == "strategist":
                strategist_llm_payloads.append(payload)

        worker_tokens = _compute_role_token_stats("worker", worker_llm_payloads)
        strategist_tokens = _compute_role_token_stats("strategist", strategist_llm_payloads)
        task_stats = _compute_task_stats(task_rows)
        repeat_stats = _compute_repeated_vector_stats(failed_rows, event_rows)
        artifact_stats = _compute_artifact_stats(artifact_rows, event_rows)
        resume_stats = _compute_cold_resume_stats(event_rows)
        cost_stats = _compute_cost_stats(
            campaign_row,
            task_rows,
            worker_tokens,
            strategist_tokens,
            worker_closing_cost,
        )
        warnings = _build_health_warnings(
            worker_tokens=worker_tokens,
            strategist_tokens=strategist_tokens,
            tasks=task_stats,
            negative_memory=repeat_stats,
            artifacts=artifact_stats,
            cold_resume=resume_stats,
        )

        raw_scope = json.loads(str(campaign_row["target_scope_json"]))
        safe_scope = [_redact_text(s, max_len=128) for s in raw_scope] if isinstance(raw_scope, list) else []

        return CampaignBenchmarkReport(
            schema_version=max(1, schema_version),
            campaign_id=str(campaign_row["id"]),
            campaign_name=_redact_text(campaign_row["name"], max_len=200) or str(campaign_row["id"]),
            campaign_status=str(campaign_row["status"]),
            target_scope=safe_scope,
            created_at=str(campaign_row["created_at"]),
            updated_at=str(campaign_row["updated_at"]),
            completed_at=(
                None
                if campaign_row["completed_at"] is None
                else str(campaign_row["completed_at"])
            ),
            steps_used=_safe_int(campaign_row["steps_used"]),
            max_steps=max(1, _safe_int(campaign_row["max_steps"])),
            total_events_analyzed=len(event_rows),
            worker_tokens=worker_tokens,
            strategist_tokens=strategist_tokens,
            tasks=task_stats,
            negative_memory=repeat_stats,
            artifacts=artifact_stats,
            cold_resume=resume_stats,
            costs=cost_stats,
            health_warnings=warnings,
        )

    def to_json(self, report: CampaignBenchmarkReport, *, indent: int = 2) -> str:
        """Serialize ``report`` cleanly to indented JSON."""
        return report.model_dump_json(indent=indent)

    def to_markdown(self, report: CampaignBenchmarkReport) -> str:
        """Render ``report`` as a readable GitHub-Flavored Markdown benchmark summary."""
        lines: list[str] = [
            f"# Campaign Benchmark Report: {report.campaign_id}",
            "",
            "| Field | Value |",
            "| :--- | :--- |",
            f"| Name | {_redact_text(report.campaign_name, max_len=160)} |",
            f"| Status | `{report.campaign_status}` |",
            f"| Scope | {', '.join(report.target_scope) or '-'} |",
            f"| Steps Used | {report.steps_used} / {report.max_steps} |",
            f"| Cost USD | ${report.costs.total_cost_usd:.4f} / ${report.costs.max_cost_usd:.4f} ({report.costs.budget_utilization_ratio * 100:.1f}%) |",
            f"| Events Analyzed | {report.total_events_analyzed} |",
            f"| Schema Version | v{report.schema_version} |",
            "",
            "## LLM Token Efficiency (avg / p95)",
            "",
            "| Role | Calls | Avg Prompt | P95 Prompt | Avg Compl. | P95 Compl. | Avg Total | P95 Total | Max Total | Cost USD | Est. Calls |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
        for label, stat in (
            ("Worker", report.worker_tokens),
            ("Strategist", report.strategist_tokens),
        ):
            lines.append(
                f"| {label} | {stat.call_count} | {stat.avg_prompt_tokens:.1f} | "
                f"{stat.p95_prompt_tokens:.1f} | {stat.avg_completion_tokens:.1f} | "
                f"{stat.p95_completion_tokens:.1f} | {stat.avg_total_tokens:.1f} | "
                f"{stat.p95_total_tokens:.1f} | {stat.max_total_tokens} | "
                f"${stat.total_cost_usd:.4f} | {stat.estimated_calls_count} |"
            )

        tk = report.tasks
        lines.extend(
            [
                "",
                "## Task Outcomes",
                "",
                "| Status | Count | Rate |",
                "| :--- | ---: | ---: |",
                f"| completed | {tk.counts_by_status.get('completed', 0)} | {tk.completed_rate * 100:.1f}% |",
                f"| stuck | {tk.counts_by_status.get('stuck', 0)} | {tk.stuck_rate * 100:.1f}% |",
                f"| failed | {tk.counts_by_status.get('failed', 0)} | {tk.failed_rate * 100:.1f}% |",
                f"| exhausted | {tk.counts_by_status.get('exhausted', 0)} | {tk.exhausted_rate * 100:.1f}% |",
                f"| interrupted | {tk.counts_by_status.get('interrupted', 0)} | {tk.interrupted_rate * 100:.1f}% |",
                f"| cancelled | {tk.counts_by_status.get('cancelled', 0)} | {tk.cancelled_rate * 100:.1f}% |",
                f"| pending | {tk.pending_tasks} | {(tk.pending_tasks / tk.total_tasks * 100.0) if tk.total_tasks > 0 else 0.0:.1f}% |",
                "",
                f"- Total tasks: **{tk.total_tasks}** | Avg attempts/task: **{tk.avg_attempts_per_task:.2f}** | Avg steps/task: **{tk.avg_steps_per_task:.2f}**",
                f"- Executed tasks: **{tk.executed_tasks}** | Executed completed: **{tk.executed_completed_rate * 100:.1f}%** | stuck: **{tk.executed_stuck_rate * 100:.1f}%** | failed: **{tk.executed_failed_rate * 100:.1f}%**",
                "",
                "## Negative Memory (`failed_attempts`)",
                "",
                "| Metric | Value |",
                "| :--- | ---: |",
                f"| Total Failed Attempts | {report.negative_memory.total_failed_attempts} |",
                f"| Unique Failed Vectors | {report.negative_memory.unique_failed_vectors} |",
                f"| Post-Failure Executions | {report.negative_memory.post_failure_executions} |",
                f"| Repeated Vectors | {report.negative_memory.repeated_vectors_count} |",
                f"| Repeated Vector Rate (target 0%) | {report.negative_memory.repeated_vector_rate * 100:.1f}% |",
            ]
        )
        if report.negative_memory.repeated_examples:
            lines.append("")
            lines.append("Sample repeated vectors:")
            for ex in report.negative_memory.repeated_examples:
                lines.append(f"- `{_redact_text(ex, max_len=180)}`")

        art = report.artifacts
        lines.extend(
            [
                "",
                "## ArtifactMiddleware Efficiency",
                "",
                "| Metric | Value |",
                "| :--- | ---: |",
                f"| Total Artifacts Recorded | {art.total_artifacts} |",
                f"| Offloaded Outputs | {art.offloaded_count} |",
                f"| Raw Bytes | {art.total_raw_bytes} |",
                f"| Preview Bytes | {art.total_preview_bytes} |",
                f"| Bytes Saved | {art.bytes_saved} ({art.savings_ratio * 100:.1f}%) |",
                f"| `grep_artifact` Calls | {art.grep_artifact_calls} |",
                f"| `read_artifact_lines` Calls | {art.read_artifact_lines_calls} |",
                f"| Total Excavations | {art.total_excavations} ({art.excavations_per_offload:.2f}/offload) |",
                f"| Preview Fallback Used | `{art.uses_estimated_preview_fallback}` |",
            ]
        )

        cr = report.cold_resume
        lines.extend(
            [
                "",
                "## Cold-Resume Integrity",
                "",
                "| Metric | Value |",
                "| :--- | ---: |",
                f"| Interrupted Events | {cr.interrupted_events_count} |",
                f"| Reconciled Crashes | {cr.reconciled_crash_count} |",
                f"| Reconciled Exhausted | {cr.reconciled_exhausted_count} |",
                f"| Resumed Tasks | {cr.resumed_tasks_count} |",
                f"| Completed Tasks Re-executed | {cr.completed_tasks_reexecuted} |",
                f"| Integrity OK | `{cr.integrity_ok}` |",
            ]
        )

        costs = report.costs
        lines.extend(
            [
                "",
                "## Cost Breakdown",
                "",
                f"- Strategist: **${costs.by_role.get('strategist', 0.0):.4f}** | Worker: **${costs.by_role.get('worker', 0.0):.4f}** (closing: ${costs.worker_closing_cost_usd:.4f}) | Derived fallback: `{costs.uses_derived_role_fallback}`",
                "",
                "| Phase | Steps | Cost USD |",
                "| :--- | ---: | ---: |",
            ]
        )
        if costs.by_phase:
            for phase in sorted(costs.by_phase.keys()):
                lines.append(
                    f"| {phase} | {costs.steps_by_phase.get(phase, 0)} | ${costs.by_phase[phase]:.4f} |"
                )
        else:
            lines.append("| (none) | 0 | $0.0000 |")

        lines.extend(["", "## Calibration & Health Warnings", ""])
        if report.health_warnings:
            for warning in report.health_warnings:
                lines.append(f"- {_redact_text(warning, max_len=240)}")
        else:
            lines.append("- None — all measured KPIs are within healthy thresholds.")

        return "\n".join(lines) + "\n"


__all__ = [
    "ArtifactEfficiencyStats",
    "CampaignBenchmarkReport",
    "CampaignMetricsAnalyzer",
    "ColdResumeIntegrityStats",
    "CostBreakdownStats",
    "RepeatedVectorStats",
    "RoleTokenStats",
    "TaskOutcomeStats",
]
