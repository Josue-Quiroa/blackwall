"""Deterministic, 100% offline, token-bounded blackboard snapshot builder.

Builds byte-for-byte reproducible snapshots from ``OrchestratorDB`` and
``FactStore`` without importing ``tiktoken`` or performing any network I/O.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Optional

from pentestagent.store.sqlite_store import (
    CredentialRecord,
    FactStore,
    FindingRecord,
    HostRecord,
    ServiceRecord,
    redact_secrets_in_text,
)

from .contracts import FailedAttemptRecord, TaskRecord, TaskStatus
from .db import OrchestratorDB
from .state_machine import CampaignNotFoundError

_TOKEN_CHUNK_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_WHITESPACE_RE = re.compile(r"\s+")
_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}
_ACTIVE_TASK_STATUSES: frozenset[TaskStatus] = frozenset(
    {TaskStatus.RUNNING, TaskStatus.INTERRUPTED}
)
_SECTION_SEP = "\n\n"
_FACT_QUERY_CAP = 500
_TASK_QUERY_CAP = 5000
_FAILURE_QUERY_CAP = 500


@dataclass(frozen=True)
class SnapshotQuotas:
    """Fixed per-section and total token ceilings for snapshot generation."""

    max_total_tokens: int
    objective_budget_tokens: int
    facts_tokens: int
    tasks_tokens: int
    failed_attempts_tokens: int

    def __post_init__(self) -> None:
        fields = (
            ("max_total_tokens", self.max_total_tokens),
            ("objective_budget_tokens", self.objective_budget_tokens),
            ("facts_tokens", self.facts_tokens),
            ("tasks_tokens", self.tasks_tokens),
            ("failed_attempts_tokens", self.failed_attempts_tokens),
        )
        for name, value in fields:
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")


STRATEGIST_QUOTAS = SnapshotQuotas(
    max_total_tokens=2100,
    objective_budget_tokens=220,
    facts_tokens=910,
    tasks_tokens=470,
    failed_attempts_tokens=500,
)

WORKER_QUOTAS = SnapshotQuotas(
    max_total_tokens=1500,
    objective_budget_tokens=200,
    facts_tokens=650,
    tasks_tokens=300,
    failed_attempts_tokens=350,
)


@dataclass(frozen=True)
class SnapshotSectionStats:
    """Token and record accounting for a single snapshot section."""

    name: str
    tokens: int
    max_tokens: int
    included: int
    total: int
    omitted: int


@dataclass(frozen=True)
class SnapshotResult:
    """Rendered deterministic snapshot with strict token accounting."""

    text: str
    total_tokens: int
    max_tokens: int
    sections: dict[str, SnapshotSectionStats]
    mode: str
    campaign_id: str
    task_id: Optional[str] = None


def estimate_tokens(text: str) -> int:
    """Estimate tokens deterministically in pure Python (zero network, zero tiktoken).

    Monotonic over string prefixes so binary-search truncation is exact and
    reproducible across machines and environments.
    """
    if not text:
        return 0
    chunk_tokens = 0
    for match in _TOKEN_CHUNK_RE.finditer(text):
        token_text = match.group(0)
        if token_text[0].isalnum() or token_text[0] == "_":
            chunk_tokens += max(1, (len(token_text) + 3) // 4)
        else:
            chunk_tokens += 1
    utf8_tokens = (len(text.encode("utf-8")) + 3) // 4
    return max(chunk_tokens, utf8_tokens, 1)


def truncate_text_to_tokens(
    text: str, max_tokens: int, *, marker: str = "..."
) -> str:
    """Truncate ``text`` cleanly so ``estimate_tokens(result) <= max_tokens``."""
    if max_tokens <= 0 or not text:
        return ""
    if estimate_tokens(text) <= max_tokens:
        return text

    effective_marker = marker if estimate_tokens(marker) < max_tokens else ""
    lo, hi = 0, len(text)
    best = effective_marker
    while lo <= hi:
        mid = (lo + hi) // 2
        candidate = text[:mid].rstrip() + effective_marker
        if estimate_tokens(candidate) <= max_tokens:
            best = candidate
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _clean_line(text: Any, *, max_chars: int = 240) -> str:
    if text is None:
        return ""
    redacted = redact_secrets_in_text(str(text))
    collapsed = _WHITESPACE_RE.sub(" ", redacted).strip()
    if len(collapsed) <= max_chars:
        return collapsed
    if max_chars <= 3:
        return collapsed[:max_chars]
    return collapsed[: max_chars - 3] + "..."


def _pack_lines_with_omission(
    *,
    header: str,
    entries: Sequence[tuple[str, int]],
    total_records: int,
    kind: str,
    max_tokens: int,
) -> tuple[str, int, int]:
    """Pack rendered lines into ``max_tokens`` reserving space for omission footer.

    Each element in ``entries`` is ``(line_text, raw_record_count)``.
    Returns ``(section_text, included_record_count, omitted_record_count)``.
    """
    if total_records <= 0 or not entries:
        empty_text = f"{header}\n(none)"
        return truncate_text_to_tokens(empty_text, max_tokens), 0, max(0, total_records)

    lines: list[str] = [header]
    included = 0

    for idx, (entry_text, weight) in enumerate(entries):
        remaining_after = max(0, total_records - (included + weight))
        # Also detect when query capped below total_records on the final entry.
        is_last_entry = idx + 1 == len(entries)
        candidate_lines = [*lines, entry_text]
        if remaining_after > 0:
            footer = f"... [omitted {remaining_after} of {total_records} {kind}]"
            candidate_text = "\n".join([*candidate_lines, footer])
        else:
            candidate_text = "\n".join(candidate_lines)

        if estimate_tokens(candidate_text) <= max_tokens:
            lines.append(entry_text)
            included += weight
            if is_last_entry and remaining_after > 0:
                lines.append(
                    f"... [omitted {remaining_after} of {total_records} {kind}]"
                )
            continue

        # Entry does not fit: append exact omission count footer and stop.
        omitted = max(0, total_records - included)
        if omitted > 0:
            footer = f"... [omitted {omitted} of {total_records} {kind}]"
            with_footer = "\n".join([*lines, footer])
            if estimate_tokens(with_footer) <= max_tokens:
                return with_footer, included, omitted
            # If footer itself barely overflows, trim from header+footer strictly.
            return (
                truncate_text_to_tokens(with_footer, max_tokens),
                included,
                omitted,
            )
        break

    omitted = max(0, total_records - included)
    result = "\n".join(lines)
    if estimate_tokens(result) > max_tokens:
        result = truncate_text_to_tokens(result, max_tokens)
    return result, included, omitted


def _format_finding(rec: FindingRecord) -> str:
    tag = "VERIFIED" if rec.verified else "UNVERIFIED"
    title = _clean_line(rec.title, max_chars=120)
    target = _clean_line(rec.target, max_chars=80)
    status = _clean_line(rec.status, max_chars=32)
    return f"- [finding:{rec.severity}:{tag}] {target} | {title} ({status})"


def _format_credential(rec: CredentialRecord) -> str:
    validity = (
        "valid" if rec.valid is True else ("invalid" if rec.valid is False else "unknown")
    )
    user = _clean_line(rec.username, max_chars=64)
    sec_ref = _clean_line(rec.secret_ref_or_redacted, max_chars=80)
    source = _clean_line(rec.source, max_chars=48) or "unknown"
    return f"- [cred:{validity}] {user} ({rec.secret_type}) ref={sec_ref} src={source}"


def _format_service(rec: ServiceRecord) -> str:
    host = _clean_line(rec.host, max_chars=80)
    svc = _clean_line(rec.service, max_chars=40) or "unknown"
    ver = _clean_line(rec.version, max_chars=48)
    ver_part = f" {ver}" if ver else ""
    return f"- [svc] {host}:{rec.port}/{rec.proto} {svc}{ver_part}"


def _format_host(rec: HostRecord) -> str:
    host = _clean_line(rec.ip_or_host, max_chars=80)
    os_name = _clean_line(rec.os, max_chars=48)
    scope = _clean_line(rec.scope_tag, max_chars=32)
    extras = [p for p in (os_name, f"scope={scope}" if scope else "") if p]
    suffix = f" ({', '.join(extras)})" if extras else ""
    return f"- [host] {host}{suffix}"


def _format_task_strategist(task: TaskRecord) -> str:
    obj = _clean_line(task.objective, max_chars=96)
    summary = (
        f" | summary={_clean_line(task.result_summary, max_chars=80)}"
        if task.result_summary
        else ""
    )
    deps = f" deps={','.join(task.depends_on)}" if task.depends_on else ""
    return (
        f"- {task.id} [{task.status.value}] p={task.priority} "
        f"{task.phase.value} {task.host} att={task.attempts}/{task.max_attempts}"
        f"{deps}: {obj}{summary}"
    )


def _format_task_worker(task: TaskRecord) -> str:
    """Format related tasks for workers without leaking unrelated objectives."""
    summary = (
        _clean_line(task.result_summary, max_chars=120)
        if task.result_summary
        else "no summary"
    )
    return f"- {task.id} [{task.status.value}] {task.phase.value} {task.host}: {summary}"


class SnapshotBuilder:
    """Constructs deterministic, token-bounded views of the campaign blackboard."""

    def __init__(
        self,
        db: OrchestratorDB,
        fact_store: Optional[FactStore] = None,
        *,
        strategist_quotas: Optional[SnapshotQuotas] = None,
        worker_quotas: Optional[SnapshotQuotas] = None,
        runtime_capabilities: Optional[str] = None,
    ) -> None:
        self.db = db
        self.fact_store = fact_store
        self.strategist_quotas = strategist_quotas or STRATEGIST_QUOTAS
        self.worker_quotas = worker_quotas or WORKER_QUOTAS
        self.runtime_capabilities = runtime_capabilities

    def _compute_effective_budgets(
        self, quotas: SnapshotQuotas
    ) -> tuple[int, int, int, int]:
        # Reserve tokens for the 3 "\n\n" separators joining the 4 sections.
        sep_reserve = estimate_tokens(_SECTION_SEP * 3) + 1
        obj_b = quotas.objective_budget_tokens
        facts_b = quotas.facts_tokens
        tasks_b = quotas.tasks_tokens
        fails_b = quotas.failed_attempts_tokens

        budget_cap = max(4, quotas.max_total_tokens - sep_reserve)
        excess = (obj_b + facts_b + tasks_b + fails_b) - budget_cap
        if excess > 0:
            trim_facts = min(excess, max(0, facts_b - 1))
            facts_b -= trim_facts
            excess -= trim_facts
        if excess > 0:
            trim_tasks = min(excess, max(0, tasks_b - 1))
            tasks_b -= trim_tasks
            excess -= trim_tasks
        if excess > 0:
            trim_fails = min(excess, max(0, fails_b - 1))
            fails_b -= trim_fails
            excess -= trim_fails
        if excess > 0:
            obj_b = max(1, obj_b - excess)
        return obj_b, facts_b, tasks_b, fails_b

    def _build_objective_section(
        self,
        *,
        campaign_id: str,
        name: str,
        status: str,
        objective: str,
        scope: Sequence[str],
        cost_used: float,
        cost_remaining: float,
        max_cost: float,
        steps_used: int,
        steps_remaining: int,
        max_steps: int,
        planner_cycle: Optional[int],
        max_planner_cycles: Optional[int],
        max_tokens: int,
        focus_host: Optional[str] = None,
        runtime_capabilities: Optional[str] = None,
    ) -> str:
        header = "## Objective & Budget"
        cycle_part = ""
        if planner_cycle is not None:
            if max_planner_cycles is not None:
                cycle_part = f" | Planner Cycle: {planner_cycle}/{max_planner_cycles}"
            else:
                cycle_part = f" | Planner Cycle: {planner_cycle}"
        focus_part = f" | Focus Host: {_clean_line(focus_host, max_chars=80)}" if focus_host else ""
        sorted_scope = ", ".join(sorted(_clean_line(s, max_chars=64) for s in scope))
        meta_line = (
            f"Campaign: {campaign_id} ({_clean_line(name, max_chars=60)}) | "
            f"Status: {status}{cycle_part}{focus_part}"
        )
        pct_left = (
            min(100.0, max(0.0, (cost_remaining / max_cost) * 100.0))
            if max_cost > 0
            else 0.0
        )
        budget_line = (
            f"Budget: ${cost_used:.4f} used / ${max_cost:.4f} max "
            f"(${cost_remaining:.4f} remaining, {pct_left:.1f}% left) | "
            f"Steps: {steps_used} used / {max_steps} max ({steps_remaining} remaining)"
        )
        scope_line = f"Scope: {sorted_scope}"
        base_lines = [header, meta_line, budget_line, scope_line]
        if runtime_capabilities:
            cleaned_rt = _clean_line(runtime_capabilities, max_chars=300)
            if cleaned_rt:
                base_lines.append(f"Runtime: {cleaned_rt}")
        base = "\n".join(base_lines)
        obj_prefix = "Objective: "
        base_tokens = estimate_tokens(base + "\n" + obj_prefix)
        if base_tokens >= max_tokens:
            return truncate_text_to_tokens(base, max_tokens)
        avail_for_obj = max_tokens - base_tokens
        cleaned_obj = _clean_line(objective, max_chars=1200)
        clipped_obj = truncate_text_to_tokens(cleaned_obj, avail_for_obj)
        full = f"{base}\n{obj_prefix}{clipped_obj}"
        return truncate_text_to_tokens(full, max_tokens)

    def _collect_ranked_facts(
        self, *, focus_host: Optional[str] = None
    ) -> tuple[list[tuple[str, int]], int]:
        if self.fact_store is None:
            return [], 0

        summary = self.fact_store.get_summary()
        total_facts = (
            int(summary.get("hosts", 0))
            + int(summary.get("services", 0))
            + int(summary.get("credentials", 0))
            + int(summary.get("findings_total", 0))
        )
        if total_facts == 0:
            return [], 0

        findings = self.fact_store.query_findings(limit=_FACT_QUERY_CAP)
        credentials = self.fact_store.query_credentials(limit=_FACT_QUERY_CAP)
        services = self.fact_store.query_services(limit=_FACT_QUERY_CAP)
        hosts = self.fact_store.query_hosts(limit=_FACT_QUERY_CAP)

        norm_focus = focus_host.strip().lower() if focus_host else None

        def _host_prio(host_val: str) -> int:
            if norm_focus is None:
                return 0
            return 0 if host_val.strip().lower() == norm_focus else 1

        verified_findings = sorted(
            (f for f in findings if f.verified),
            key=lambda f: (_host_prio(f.target), _SEVERITY_RANK.get(f.severity, 99), -f.id),
        )
        unverified_findings = sorted(
            (f for f in findings if not f.verified),
            key=lambda f: (_host_prio(f.target), _SEVERITY_RANK.get(f.severity, 99), -f.id),
        )
        valid_creds = sorted(
            (c for c in credentials if c.valid is True),
            key=lambda c: -c.id,
        )
        other_creds = sorted(
            (c for c in credentials if c.valid is not True),
            key=lambda c: (0 if c.valid is None else 1, -c.id),
        )
        ordered_services = sorted(
            services,
            key=lambda s: (_host_prio(s.host), s.host.lower(), s.port, s.proto),
        )
        ordered_hosts = sorted(
            hosts,
            key=lambda h: (_host_prio(h.ip_or_host), -h.id, h.ip_or_host.lower()),
        )

        entries: list[tuple[str, int]] = []
        if norm_focus is not None:
            # Worker mode: focus host facts first, then global high-signal facts.
            focus_f = [f for f in verified_findings if _host_prio(f.target) == 0]
            focus_uf = [f for f in unverified_findings if _host_prio(f.target) == 0]
            focus_s = [s for s in ordered_services if _host_prio(s.host) == 0]
            focus_h = [h for h in ordered_hosts if _host_prio(h.ip_or_host) == 0]
            other_f = [f for f in verified_findings if _host_prio(f.target) != 0]
            other_uf = [f for f in unverified_findings if _host_prio(f.target) != 0]
            other_s = [s for s in ordered_services if _host_prio(s.host) != 0]
            other_h = [h for h in ordered_hosts if _host_prio(h.ip_or_host) != 0]

            for item_f in (*focus_f, *focus_uf):
                entries.append((_format_finding(item_f), 1))
            for item_s in focus_s:
                entries.append((_format_service(item_s), 1))
            for item_h in focus_h:
                entries.append((_format_host(item_h), 1))
            for item_c in valid_creds:
                entries.append((_format_credential(item_c), 1))
            for item_f in (*other_f, *other_uf):
                entries.append((_format_finding(item_f), 1))
            for item_s in other_s:
                entries.append((_format_service(item_s), 1))
            for item_h in other_h:
                entries.append((_format_host(item_h), 1))
            for item_c in other_creds:
                entries.append((_format_credential(item_c), 1))
        else:
            for item_f in verified_findings:
                entries.append((_format_finding(item_f), 1))
            for item_c in valid_creds:
                entries.append((_format_credential(item_c), 1))
            for item_f in unverified_findings:
                entries.append((_format_finding(item_f), 1))
            for item_s in ordered_services:
                entries.append((_format_service(item_s), 1))
            for item_h in ordered_hosts:
                entries.append((_format_host(item_h), 1))
            for item_c in other_creds:
                entries.append((_format_credential(item_c), 1))

        return entries, total_facts

    def _collect_task_entries(
        self,
        campaign_id: str,
        *,
        worker_task: Optional[TaskRecord] = None,
    ) -> tuple[list[tuple[str, int]], int, str]:
        tasks = self.db.list_tasks(campaign_id, limit=_TASK_QUERY_CAP)
        if worker_task is not None:
            dep_set = set(worker_task.depends_on)
            focus = worker_task.host.strip().lower()
            candidates = [t for t in tasks if t.id != worker_task.id]
            dep_tasks = sorted((t for t in candidates if t.id in dep_set), key=lambda t: t.id)
            same_host = sorted(
                (
                    t
                    for t in candidates
                    if t.id not in dep_set and t.host.strip().lower() == focus
                ),
                key=lambda t: (t.updated_at, t.id),
                reverse=True,
            )
            other_tasks = sorted(
                (
                    t
                    for t in candidates
                    if t.id not in dep_set and t.host.strip().lower() != focus
                ),
                key=lambda t: (t.updated_at, t.id),
                reverse=True,
            )
            ordered = [*dep_tasks, *same_host, *other_tasks]
            return [(_format_task_worker(t), 1) for t in ordered], len(ordered), "## Tasks"

        active = sorted(
            (t for t in tasks if t.status in _ACTIVE_TASK_STATUSES),
            key=lambda t: (-t.priority, t.created_at, t.id),
        )
        pending = sorted(
            (t for t in tasks if t.status is TaskStatus.PENDING),
            key=lambda t: (-t.priority, t.created_at, t.id),
        )
        recent = sorted(
            (
                t
                for t in tasks
                if t.status not in _ACTIVE_TASK_STATUSES and t.status is not TaskStatus.PENDING
            ),
            key=lambda t: (t.updated_at, t.id),
            reverse=True,
        )
        ordered = [*active, *pending[:5], *recent[:5], *pending[5:], *recent[5:]]
        status_counts: dict[str, int] = {}
        for t in tasks:
            status_counts[t.status.value] = status_counts.get(t.status.value, 0) + 1
        tasks_header = (
            "## Tasks\n"
            f"Queue: active={len(active)} "
            f"pending={status_counts.get('pending', 0)} "
            f"completed={status_counts.get('completed', 0)} "
            f"failed={status_counts.get('failed', 0)} "
            f"stuck={status_counts.get('stuck', 0)} "
            f"cancelled={status_counts.get('cancelled', 0)}"
        )
        return [(_format_task_strategist(t), 1) for t in ordered], len(ordered), tasks_header

    def _collect_negative_memory_entries(
        self,
        campaign_id: str,
        *,
        focus_host: Optional[str] = None,
    ) -> tuple[list[tuple[str, int]], int]:
        attempts = self.db.list_failed_attempts(campaign_id, limit=_FAILURE_QUERY_CAP)
        if not attempts:
            return [], 0

        norm_focus = focus_host.strip().lower() if focus_host else None
        groups: dict[tuple[str, str], list[FailedAttemptRecord]] = defaultdict(list)
        for att in attempts:
            groups[(att.host, att.service)].append(att)

        sorted_keys = sorted(
            groups.keys(),
            key=lambda key: (
                0 if (norm_focus is not None and key[0].strip().lower() == norm_focus) else 1,
                key[0].lower(),
                key[1].lower(),
            ),
        )

        entries: list[tuple[str, int]] = []
        for host, service in sorted_keys:
            group_items = groups[(host, service)]
            # Deduplicate identical (technique, reason) pairs with occurrence counter.
            dedup: dict[tuple[str, str], dict[str, Any]] = {}
            for att in group_items:
                clean_tech = _clean_line(att.technique, max_chars=80)
                clean_reason = _clean_line(att.reason, max_chars=120)
                dkey = (clean_tech, clean_reason)
                bucket = dedup.get(dkey)
                if bucket is None:
                    dedup[dkey] = {
                        "count": 1,
                        "latest_created": att.created_at or "",
                        "latest_id": att.id or "",
                        "artifact_id": att.evidence_artifact_id,
                    }
                else:
                    bucket["count"] = int(bucket["count"]) + 1
                    cur_key = (att.created_at or "", att.id or "")
                    prev_key = (str(bucket["latest_created"]), str(bucket["latest_id"]))
                    if cur_key >= prev_key:
                        bucket["latest_created"] = cur_key[0]
                        bucket["latest_id"] = cur_key[1]
                        if att.evidence_artifact_id:
                            bucket["artifact_id"] = att.evidence_artifact_id

            sorted_dedup = sorted(
                dedup.items(),
                key=lambda kv: (str(kv[1]["latest_created"]), str(kv[1]["latest_id"])),
                reverse=True,
            )
            clean_host = _clean_line(host, max_chars=64)
            clean_svc = _clean_line(service, max_chars=48)
            for (tech, reason), meta in sorted_dedup:
                count = int(meta["count"])
                art = meta["artifact_id"]
                mult = f" x{count}" if count > 1 else ""
                art_part = f" art={art}" if art else ""
                line = f"- [{clean_host} | {clean_svc}] {tech}{mult}: {reason}{art_part}"
                entries.append((line, count))

        return entries, len(attempts)

    def _assemble_snapshot(
        self,
        *,
        campaign_id: str,
        mode: str,
        quotas: SnapshotQuotas,
        planner_cycle: Optional[int] = None,
        max_planner_cycles: Optional[int] = None,
        worker_task: Optional[TaskRecord] = None,
    ) -> SnapshotResult:
        campaign = self.db.get_campaign(campaign_id)
        if campaign is None:
            raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

        obj_b, facts_b, tasks_b, fails_b = self._compute_effective_budgets(quotas)
        focus_host = worker_task.host if worker_task is not None else None

        cost_remaining = max(0.0, campaign.max_cost_usd - campaign.cost_used_usd)
        steps_remaining = max(0, campaign.max_steps - campaign.steps_used)

        obj_text = self._build_objective_section(
            campaign_id=campaign.id,
            name=campaign.name,
            status=campaign.status.value,
            objective=campaign.objective,
            scope=campaign.target_scope,
            cost_used=campaign.cost_used_usd,
            cost_remaining=cost_remaining,
            max_cost=campaign.max_cost_usd,
            steps_used=campaign.steps_used,
            steps_remaining=steps_remaining,
            max_steps=campaign.max_steps,
            planner_cycle=planner_cycle,
            max_planner_cycles=max_planner_cycles,
            max_tokens=obj_b,
            focus_host=focus_host,
            runtime_capabilities=self.runtime_capabilities,
        )

        fact_entries, total_facts = self._collect_ranked_facts(focus_host=focus_host)
        facts_text, facts_inc, facts_omit = _pack_lines_with_omission(
            header="## Confirmed Facts",
            entries=fact_entries,
            total_records=total_facts,
            kind="facts",
            max_tokens=facts_b,
        )

        task_entries, total_tasks, tasks_header = self._collect_task_entries(
            campaign_id, worker_task=worker_task
        )
        tasks_text, tasks_inc, tasks_omit = _pack_lines_with_omission(
            header=tasks_header,
            entries=task_entries,
            total_records=total_tasks,
            kind="tasks",
            max_tokens=tasks_b,
        )

        fail_entries, total_fails = self._collect_negative_memory_entries(
            campaign_id, focus_host=focus_host
        )
        fails_text, fails_inc, fails_omit = _pack_lines_with_omission(
            header="## Negative Memory (failed_attempts)",
            entries=fail_entries,
            total_records=total_fails,
            kind="failed_attempts",
            max_tokens=fails_b,
        )

        full_text = _SECTION_SEP.join([obj_text, facts_text, tasks_text, fails_text])
        if estimate_tokens(full_text) > quotas.max_total_tokens:
            excess = estimate_tokens(full_text) - quotas.max_total_tokens
            new_facts_b = max(1, estimate_tokens(facts_text) - excess - 1)
            facts_text, facts_inc, facts_omit = _pack_lines_with_omission(
                header="## Confirmed Facts",
                entries=fact_entries,
                total_records=total_facts,
                kind="facts",
                max_tokens=new_facts_b,
            )
            full_text = _SECTION_SEP.join([obj_text, facts_text, tasks_text, fails_text])
            if estimate_tokens(full_text) > quotas.max_total_tokens:
                full_text = truncate_text_to_tokens(full_text, quotas.max_total_tokens)

        sections = {
            "objective_budget": SnapshotSectionStats(
                name="objective_budget",
                tokens=estimate_tokens(obj_text),
                max_tokens=quotas.objective_budget_tokens,
                included=1,
                total=1,
                omitted=0,
            ),
            "facts": SnapshotSectionStats(
                name="facts",
                tokens=estimate_tokens(facts_text),
                max_tokens=quotas.facts_tokens,
                included=facts_inc,
                total=total_facts,
                omitted=facts_omit,
            ),
            "tasks": SnapshotSectionStats(
                name="tasks",
                tokens=estimate_tokens(tasks_text),
                max_tokens=quotas.tasks_tokens,
                included=tasks_inc,
                total=total_tasks,
                omitted=tasks_omit,
            ),
            "failed_attempts": SnapshotSectionStats(
                name="failed_attempts",
                tokens=estimate_tokens(fails_text),
                max_tokens=quotas.failed_attempts_tokens,
                included=fails_inc,
                total=total_fails,
                omitted=fails_omit,
            ),
        }

        return SnapshotResult(
            text=full_text,
            total_tokens=estimate_tokens(full_text),
            max_tokens=quotas.max_total_tokens,
            sections=sections,
            mode=mode,
            campaign_id=campaign_id,
            task_id=worker_task.id if worker_task is not None else None,
        )

    def build_strategist_snapshot(
        self,
        campaign_id: str,
        *,
        planner_cycle: Optional[int] = None,
        max_planner_cycles: Optional[int] = None,
    ) -> SnapshotResult:
        """Build a deterministic snapshot bounded to ``<= 2,100`` tokens for Strategist."""
        return self._assemble_snapshot(
            campaign_id=campaign_id,
            mode="strategist",
            quotas=self.strategist_quotas,
            planner_cycle=planner_cycle,
            max_planner_cycles=max_planner_cycles,
        )

    def build_worker_context(
        self,
        campaign_id: str,
        task: TaskRecord,
    ) -> SnapshotResult:
        """Build a deterministic initial context bounded to ``<= 1,500`` tokens for Worker."""
        return self._assemble_snapshot(
            campaign_id=campaign_id,
            mode="worker",
            quotas=self.worker_quotas,
            worker_task=task,
        )


__all__ = [
    "STRATEGIST_QUOTAS",
    "SnapshotBuilder",
    "SnapshotQuotas",
    "SnapshotResult",
    "SnapshotSectionStats",
    "WORKER_QUOTAS",
    "estimate_tokens",
    "truncate_text_to_tokens",
]
