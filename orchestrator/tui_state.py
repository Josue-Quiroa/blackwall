"""Decoupled campaign UI state and pure Rich renderers for TUI integration."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from rich.text import Text

from pentestagent.store.sqlite_store import redact_secrets_in_text

from .contracts import TaskStatus
from .db import OrchestratorDB
from .state_machine import CampaignNotFoundError

_MAX_RECENT_EVENTS = 20
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_ui_text(text: Optional[str], *, max_len: int = 200) -> str:
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", redact_secrets_in_text(str(text or "")))
    cleaned = redacted.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max(0, max_len - 3)] + "..."


class CampaignEventType(str, Enum):
    """Typed lifecycle events emitted by ``CampaignRunner`` and ``EphemeralWorker``."""

    CAMPAIGN_STARTED = "campaign_started"
    CAMPAIGN_RESUMED = "campaign_resumed"
    PLANNER_CYCLE = "planner_cycle"
    TASK_DISPATCHED = "task_dispatched"
    WORKER_STEP = "worker_step"
    TASK_FINISHED = "task_finished"
    TASK_STUCK = "task_stuck"
    TASK_EXHAUSTED = "task_exhausted"
    BUDGET_EXCEEDED = "budget_exceeded"
    CAMPAIGN_PAUSED = "campaign_paused"
    CAMPAIGN_COMPLETED = "campaign_completed"
    CAMPAIGN_FAILED = "campaign_failed"


@dataclass(frozen=True)
class CampaignEvent:
    """Immutable event payload passed to UI subscribers."""

    event_type: CampaignEventType
    campaign_id: str
    timestamp: str = field(default_factory=_utc_now_iso)
    campaign_status: Optional[str] = None
    task_id: Optional[str] = None
    phase: Optional[str] = None
    tool_profile: Optional[str] = None
    attempts: Optional[int] = None
    max_attempts: Optional[int] = None
    task_steps: Optional[int] = None
    task_max_steps: Optional[int] = None
    task_cost_usd: Optional[float] = None
    task_max_cost_usd: Optional[float] = None
    campaign_steps: Optional[int] = None
    campaign_max_steps: Optional[int] = None
    campaign_cost_usd: Optional[float] = None
    campaign_max_cost_usd: Optional[float] = None
    queue_counts: Mapping[str, int] = field(default_factory=dict)
    message: str = ""
    planner_cycle: Optional[int] = None


@dataclass(frozen=True)
class ActiveTaskView:
    """Snapshot of the currently active orchestrated task."""

    task_id: str
    phase: str
    tool_profile: str
    attempts: int
    max_attempts: int


@dataclass(frozen=True)
class QueueSummary:
    """Aggregated task counts across orchestration queue states."""

    pending: int = 0
    running: int = 0
    completed: int = 0
    stuck: int = 0
    exhausted: int = 0
    failed: int = 0
    interrupted: int = 0
    cancelled: int = 0

    @property
    def total(self) -> int:
        return (
            self.pending
            + self.running
            + self.completed
            + self.stuck
            + self.exhausted
            + self.failed
            + self.interrupted
            + self.cancelled
        )

    @classmethod
    def from_counts(cls, counts: Mapping[str, int]) -> QueueSummary:
        return cls(
            pending=max(0, int(counts.get(TaskStatus.PENDING.value, 0))),
            running=max(0, int(counts.get(TaskStatus.RUNNING.value, 0))),
            completed=max(0, int(counts.get(TaskStatus.COMPLETED.value, 0))),
            stuck=max(0, int(counts.get(TaskStatus.STUCK.value, 0))),
            exhausted=max(0, int(counts.get(TaskStatus.EXHAUSTED.value, 0))),
            failed=max(0, int(counts.get(TaskStatus.FAILED.value, 0))),
            interrupted=max(0, int(counts.get(TaskStatus.INTERRUPTED.value, 0))),
            cancelled=max(0, int(counts.get(TaskStatus.CANCELLED.value, 0))),
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "pending": self.pending,
            "running": self.running,
            "completed": self.completed,
            "stuck": self.stuck,
            "exhausted": self.exhausted,
            "failed": self.failed,
            "interrupted": self.interrupted,
            "cancelled": self.cancelled,
            "total": self.total,
        }


@dataclass(frozen=True)
class DualBudgetView:
    """Live dual budget tracking for active task and global campaign."""

    task_steps: int = 0
    task_max_steps: int = 0
    task_cost_usd: float = 0.0
    task_max_cost_usd: float = 0.0
    campaign_steps: int = 0
    campaign_max_steps: int = 0
    campaign_cost_usd: float = 0.0
    campaign_max_cost_usd: float = 0.0

    def to_dict(self) -> dict[str, float | int]:
        return {
            "task_steps": self.task_steps,
            "task_max_steps": self.task_max_steps,
            "task_cost_usd": self.task_cost_usd,
            "task_max_cost_usd": self.task_max_cost_usd,
            "campaign_steps": self.campaign_steps,
            "campaign_max_steps": self.campaign_max_steps,
            "campaign_cost_usd": self.campaign_cost_usd,
            "campaign_max_cost_usd": self.campaign_max_cost_usd,
        }


_TERMINAL_OR_STOP_EVENTS = frozenset(
    {
        CampaignEventType.CAMPAIGN_COMPLETED,
        CampaignEventType.CAMPAIGN_PAUSED,
        CampaignEventType.CAMPAIGN_FAILED,
        CampaignEventType.BUDGET_EXCEEDED,
    }
)


class CampaignUIState:
    """Mutable, terminal-independent view model for live orchestrated campaigns."""

    def __init__(self) -> None:
        self.campaign_id: Optional[str] = None
        self.campaign_status: str = "idle"
        self.planner_cycle: int = 0
        self.active_task: Optional[ActiveTaskView] = None
        self.queue: QueueSummary = QueueSummary()
        self.budget: DualBudgetView = DualBudgetView()
        self.last_event_type: Optional[CampaignEventType] = None
        self.last_message: str = ""
        self.recent_events: list[str] = []

    def apply_event(self, event: CampaignEvent) -> None:
        """Apply a single ``CampaignEvent`` deterministically with secret redaction."""
        self.campaign_id = event.campaign_id
        self.last_event_type = event.event_type

        if event.campaign_status:
            self.campaign_status = event.campaign_status
        elif event.event_type is CampaignEventType.BUDGET_EXCEEDED:
            self.campaign_status = "budget_exceeded"
        elif event.event_type is CampaignEventType.CAMPAIGN_COMPLETED:
            self.campaign_status = "completed"
        elif event.event_type is CampaignEventType.CAMPAIGN_PAUSED:
            self.campaign_status = "paused"
        elif event.event_type is CampaignEventType.CAMPAIGN_FAILED:
            self.campaign_status = "failed"

        if event.planner_cycle is not None:
            self.planner_cycle = max(0, event.planner_cycle)

        if event.queue_counts:
            self.queue = QueueSummary.from_counts(event.queue_counts)

        if event.event_type in (
            CampaignEventType.TASK_DISPATCHED,
            CampaignEventType.WORKER_STEP,
        ):
            if event.task_id is not None:
                prev = self.active_task
                self.active_task = ActiveTaskView(
                    task_id=event.task_id,
                    phase=event.phase or (prev.phase if prev else "unknown"),
                    tool_profile=event.tool_profile
                    or (prev.tool_profile if prev else "unknown"),
                    attempts=event.attempts
                    if event.attempts is not None
                    else (prev.attempts if prev else 0),
                    max_attempts=event.max_attempts
                    if event.max_attempts is not None
                    else (prev.max_attempts if prev else 0),
                )
        elif event.event_type in _TERMINAL_OR_STOP_EVENTS:
            self.active_task = None
        elif event.event_type in (
            CampaignEventType.TASK_FINISHED,
            CampaignEventType.TASK_STUCK,
            CampaignEventType.TASK_EXHAUSTED,
        ):
            if self.active_task is not None and (
                event.task_id is None or self.active_task.task_id == event.task_id
            ):
                self.active_task = None

        self.budget = DualBudgetView(
            task_steps=event.task_steps
            if event.task_steps is not None
            else self.budget.task_steps,
            task_max_steps=event.task_max_steps
            if event.task_max_steps is not None
            else self.budget.task_max_steps,
            task_cost_usd=event.task_cost_usd
            if event.task_cost_usd is not None
            else self.budget.task_cost_usd,
            task_max_cost_usd=event.task_max_cost_usd
            if event.task_max_cost_usd is not None
            else self.budget.task_max_cost_usd,
            campaign_steps=event.campaign_steps
            if event.campaign_steps is not None
            else self.budget.campaign_steps,
            campaign_max_steps=event.campaign_max_steps
            if event.campaign_max_steps is not None
            else self.budget.campaign_max_steps,
            campaign_cost_usd=event.campaign_cost_usd
            if event.campaign_cost_usd is not None
            else self.budget.campaign_cost_usd,
            campaign_max_cost_usd=event.campaign_max_cost_usd
            if event.campaign_max_cost_usd is not None
            else self.budget.campaign_max_cost_usd,
        )

        safe_msg = _safe_ui_text(event.message)
        if safe_msg:
            self.last_message = safe_msg
            entry = f"[{event.event_type.value}] {safe_msg}"
            self.recent_events.append(entry)
            if len(self.recent_events) > _MAX_RECENT_EVENTS:
                del self.recent_events[:-_MAX_RECENT_EVENTS]

    def hydrate_from_db(self, db: OrchestratorDB, campaign_id: str) -> None:
        """Rebuild UI state from persisted SQLite campaign, task, and event rows."""
        campaign = db.get_campaign(campaign_id)
        if campaign is None:
            raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

        tasks = db.list_tasks(campaign_id, limit=5000)
        counts: dict[str, int] = {}
        running_task = None
        for task in tasks:
            counts[task.status.value] = counts.get(task.status.value, 0) + 1
            if task.status is TaskStatus.RUNNING:
                running_task = task

        self.campaign_id = campaign.id
        self.campaign_status = campaign.status.value
        self.queue = QueueSummary.from_counts(counts)

        if running_task is not None:
            self.active_task = ActiveTaskView(
                task_id=running_task.id,
                phase=running_task.phase.value,
                tool_profile=running_task.tool_profile,
                attempts=running_task.attempts,
                max_attempts=running_task.max_attempts,
            )
            t_steps = running_task.steps_used
            t_max_steps = running_task.max_steps
            t_cost = running_task.cost_used_usd
            t_max_cost = running_task.max_cost_usd
        else:
            self.active_task = None
            t_steps = 0
            t_max_steps = 0
            t_cost = 0.0
            t_max_cost = 0.0

        self.budget = DualBudgetView(
            task_steps=t_steps,
            task_max_steps=t_max_steps,
            task_cost_usd=t_cost,
            task_max_cost_usd=t_max_cost,
            campaign_steps=campaign.steps_used,
            campaign_max_steps=campaign.max_steps,
            campaign_cost_usd=campaign.cost_used_usd,
            campaign_max_cost_usd=campaign.max_cost_usd,
        )

        events = db.list_task_events(campaign_id, limit=20)
        self.recent_events = [
            f"[{ev.event_type}] {_safe_ui_text(ev.reason)}" for ev in events
        ]
        if events:
            latest = events[-1]
            self.last_message = _safe_ui_text(latest.reason)
        else:
            self.last_message = ""

    def snapshot(self) -> dict[str, Any]:
        """Return a serializable snapshot dictionary of current UI state."""
        active = (
            {
                "task_id": self.active_task.task_id,
                "phase": self.active_task.phase,
                "tool_profile": self.active_task.tool_profile,
                "attempts": self.active_task.attempts,
                "max_attempts": self.active_task.max_attempts,
            }
            if self.active_task is not None
            else None
        )
        return {
            "campaign_id": self.campaign_id,
            "campaign_status": self.campaign_status,
            "planner_cycle": self.planner_cycle,
            "active_task": active,
            "queue": self.queue.to_dict(),
            "budget": self.budget.to_dict(),
            "last_event_type": (
                self.last_event_type.value if self.last_event_type is not None else None
            ),
            "last_message": self.last_message,
        }


def _pct(used: float, limit: float) -> str:
    if limit <= 0:
        return "0%"
    ratio = min(100.0, max(0.0, (used / limit) * 100.0))
    return f"{ratio:.0f}%"


def render_campaign_panel(state: CampaignUIState) -> Text:
    """Render a compact Rich ``Text`` panel for the orchestrated campaign state."""
    status_styles = {
        "running": "#22c55e",
        "paused": "#eab308",
        "completed": "#4a9f6e",
        "budget_exceeded": "#ef4444",
        "failed": "#ef4444",
        "idle": "#6b6b6b",
    }
    st_style = status_styles.get(state.campaign_status, "#9a9a9a")

    text = Text()
    cid = state.campaign_id or "--"
    text.append("Campaign: ", style="bold #d4d4d4")
    text.append(f"{cid} ", style="#9a9a9a")
    text.append(f"[{state.campaign_status.upper()}]\n", style=f"bold {st_style}")

    if state.active_task is not None:
        t = state.active_task
        text.append("Task:     ", style="bold #d4d4d4")
        text.append(
            f"{t.task_id} ({t.phase} | profile={t.tool_profile} | "
            f"att={t.attempts}/{t.max_attempts})\n",
            style="#9a9a9a",
        )
    else:
        text.append("Task:     ", style="bold #d4d4d4")
        text.append("--\n", style="#525252")

    q = state.queue
    text.append("Queue:    ", style="bold #d4d4d4")
    text.append(
        f"P:{q.pending} R:{q.running} C:{q.completed} "
        f"S:{q.stuck} E:{q.exhausted}\n",
        style="#9a9a9a",
    )

    b = state.budget
    text.append("Task $:   ", style="bold #d4d4d4")
    text.append(
        f"${b.task_cost_usd:.2f}/${b.task_max_cost_usd:.2f} "
        f"| {b.task_steps}/{b.task_max_steps} steps\n",
        style="#9a9a9a",
    )
    text.append("Camp $:   ", style="bold #d4d4d4")
    text.append(
        f"${b.campaign_cost_usd:.2f}/${b.campaign_max_cost_usd:.2f} "
        f"({_pct(b.campaign_cost_usd, b.campaign_max_cost_usd)}) "
        f"| {b.campaign_steps}/{b.campaign_max_steps} steps",
        style="#9a9a9a",
    )

    if state.last_message:
        prefix = (
            f"[{state.last_event_type.value}] "
            if state.last_event_type is not None
            else ""
        )
        text.append("\nLast:     ", style="bold #d4d4d4")
        text.append(f"{prefix}{state.last_message}", style=st_style)

    return text


def render_campaign_status_line(state: CampaignUIState) -> str:
    """Render a compact single-line summary suitable for the TUI status bar."""
    status = state.campaign_status
    q = state.queue
    b = state.budget
    if state.active_task is not None:
        t = state.active_task
        return (
            f"campaign={status} | {t.task_id} [{t.phase}/{t.tool_profile}] "
            f"att={t.attempts}/{t.max_attempts} | "
            f"Q(P:{q.pending} C:{q.completed} S:{q.stuck} E:{q.exhausted}) | "
            f"${b.campaign_cost_usd:.2f}/${b.campaign_max_cost_usd:.2f}"
        )
    return (
        f"campaign={status} | "
        f"Q(P:{q.pending} C:{q.completed} S:{q.stuck} E:{q.exhausted}) | "
        f"${b.campaign_cost_usd:.2f}/${b.campaign_max_cost_usd:.2f}"
    )


__all__ = [
    "ActiveTaskView",
    "CampaignEvent",
    "CampaignEventType",
    "CampaignUIState",
    "DualBudgetView",
    "QueueSummary",
    "render_campaign_panel",
    "render_campaign_status_line",
]
