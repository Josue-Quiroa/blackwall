"""Strict task state machine, iterative DAG validation, and crash reconciliation."""

from __future__ import annotations

import math
import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Optional

from .contracts import TaskCreateSpec, TaskRecord, TaskStatus
from .db import OrchestratorDB

TERMINAL_STATUSES: frozenset[TaskStatus] = frozenset(
    {TaskStatus.COMPLETED, TaskStatus.EXHAUSTED, TaskStatus.CANCELLED}
)

VALID_TRANSITIONS: Mapping[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.PENDING: frozenset({TaskStatus.RUNNING, TaskStatus.CANCELLED}),
    TaskStatus.RUNNING: frozenset(
        {
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
            TaskStatus.STUCK,
            TaskStatus.EXHAUSTED,
            TaskStatus.INTERRUPTED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.FAILED: frozenset(
        {TaskStatus.PENDING, TaskStatus.EXHAUSTED, TaskStatus.CANCELLED}
    ),
    TaskStatus.STUCK: frozenset(
        {TaskStatus.PENDING, TaskStatus.EXHAUSTED, TaskStatus.CANCELLED}
    ),
    TaskStatus.INTERRUPTED: frozenset(
        {
            TaskStatus.RUNNING,
            TaskStatus.PENDING,
            TaskStatus.EXHAUSTED,
            TaskStatus.CANCELLED,
        }
    ),
    TaskStatus.EXHAUSTED: frozenset(),
    TaskStatus.COMPLETED: frozenset(),
    TaskStatus.CANCELLED: frozenset(),
}

_RUNNABLE_STATUSES: frozenset[TaskStatus] = frozenset(
    {TaskStatus.PENDING, TaskStatus.INTERRUPTED}
)
_AUTO_EXHAUST_TARGETS: frozenset[TaskStatus] = frozenset(
    {TaskStatus.FAILED, TaskStatus.STUCK}
)


class OrchestratorStateError(Exception):
    """Base exception for orchestrator state-machine and DAG errors."""


class CampaignNotFoundError(OrchestratorStateError):
    """Raised when an operation references a non-existent campaign."""


class TaskNotFoundError(OrchestratorStateError):
    """Raised when an operation references a non-existent task."""


class InvalidTransitionError(OrchestratorStateError):
    """Raised when a requested task status transition violates the state matrix."""

    def __init__(
        self,
        task_id: str,
        from_status: TaskStatus,
        to_status: TaskStatus,
        reason: str = "",
    ) -> None:
        self.task_id = task_id
        self.from_status = from_status
        self.to_status = to_status
        self.reason = reason
        detail = f": {reason}" if reason else ""
        super().__init__(
            f"Invalid transition for task {task_id!r} "
            f"from {from_status.value!r} to {to_status.value!r}{detail}"
        )


class DependencyCycleError(OrchestratorStateError):
    """Raised when task dependencies introduce a cycle or self-reference."""

    def __init__(self, cycle: Sequence[str]) -> None:
        self.cycle = list(cycle)
        chain = " -> ".join(self.cycle)
        super().__init__(f"Dependency cycle detected: {chain}")


class OrphanDependencyError(OrchestratorStateError):
    """Raised when task dependencies do not exist or belong to another campaign."""

    def __init__(
        self,
        task_id: str,
        *,
        missing_dependencies: Sequence[str] = (),
        cross_campaign_dependencies: Sequence[str] = (),
    ) -> None:
        self.task_id = task_id
        self.missing_dependencies = list(missing_dependencies)
        self.cross_campaign_dependencies = list(cross_campaign_dependencies)
        parts: list[str] = []
        if self.missing_dependencies:
            parts.append(f"missing={self.missing_dependencies}")
        if self.cross_campaign_dependencies:
            parts.append(f"cross_campaign={self.cross_campaign_dependencies}")
        detail = ", ".join(parts) if parts else "unknown"
        super().__init__(f"Invalid dependencies for task {task_id!r} ({detail})")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_valid_transition(from_status: TaskStatus, to_status: TaskStatus) -> bool:
    """Return ``True`` if moving from ``from_status`` to ``to_status`` is allowed."""
    return to_status in VALID_TRANSITIONS.get(from_status, frozenset())


def validate_dag(graph: Mapping[str, Sequence[str]]) -> None:
    """Validate that ``graph`` is acyclic using an iterative 3-color DFS.

    Avoids recursion entirely so arbitrarily deep task chains cannot trigger
    ``RecursionError``. Nodes are visited in deterministic sorted order.
    """
    unvisited, visiting, visited = 0, 1, 2
    color: dict[str, int] = {}
    sorted_nodes = sorted(graph.keys())

    # Map every referenced node deterministically.
    for start in sorted_nodes:
        if color.get(start, unvisited) != unvisited:
            continue

        # Explicit DFS stack entries: [node, next_dep_index]
        stack: list[tuple[str, int]] = [(start, 0)]
        path: list[str] = [start]
        path_index: dict[str, int] = {start: 0}
        color[start] = visiting

        while stack:
            node, idx = stack[-1]
            deps = graph.get(node, ())
            if idx >= len(deps):
                stack.pop()
                path.pop()
                path_index.pop(node, None)
                color[node] = visited
                continue

            stack[-1] = (node, idx + 1)
            dep = deps[idx]
            if dep == node:
                raise DependencyCycleError([node])

            dep_state = color.get(dep, unvisited)
            if dep_state == visiting:
                cycle_start = path_index[dep]
                cycle_nodes = path[cycle_start:]
                raise DependencyCycleError(cycle_nodes)
            if dep_state == unvisited:
                color[dep] = visiting
                path_index[dep] = len(path)
                path.append(dep)
                stack.append((dep, 0))


class TaskStateMachine:
    """Enforces DAG integrity, transition rules, auto-exhaustion, and crash recovery."""

    def __init__(self, db: OrchestratorDB) -> None:
        self.db = db

    def create_tasks(
        self,
        campaign_id: str,
        specs: Sequence[TaskCreateSpec],
        *,
        task_ids: Optional[Sequence[str]] = None,
    ) -> list[TaskRecord]:
        """Atomically validate dependencies/DAG and persist a batch of tasks."""
        if not specs:
            return []
        if task_ids is not None and len(task_ids) != len(specs):
            raise ValueError("task_ids length must match specs length")

        resolved_ids = (
            [str(tid) for tid in task_ids]
            if task_ids is not None
            else [f"task-{uuid.uuid4().hex}" for _ in specs]
        )
        if len(set(resolved_ids)) != len(resolved_ids):
            raise ValueError("task_ids must be unique within the batch")
        for tid in resolved_ids:
            if not tid.strip():
                raise ValueError("task_ids must not contain empty values")

        batch_id_set = set(resolved_ids)

        with self.db.transaction() as conn:
            campaign = self.db.get_campaign(campaign_id, conn=conn)
            if campaign is None:
                raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

            existing_tasks = self.db.list_tasks(campaign_id, limit=5000, conn=conn)
            existing_campaign_ids = {t.id for t in existing_tasks}
            all_known_campaign_ids = existing_campaign_ids | batch_id_set

            # Collect all external dependency IDs referenced by the new batch.
            external_deps: list[str] = []
            for spec in specs:
                for dep in spec.depends_on:
                    if dep not in all_known_campaign_ids:
                        external_deps.append(dep)
            dep_owners = self.db.get_task_campaigns_by_ids(external_deps, conn=conn)

            # Check self-loops first so callers get DependencyCycleError cleanly,
            # then orphan/cross-campaign errors.
            for tid, spec in zip(resolved_ids, specs, strict=True):
                if tid in spec.depends_on:
                    raise DependencyCycleError([tid])

                missing: list[str] = []
                cross_campaign: list[str] = []
                for dep in spec.depends_on:
                    if dep in all_known_campaign_ids:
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

            # Validate full campaign DAG (existing + new batch).
            full_graph: dict[str, list[str]] = {
                t.id: list(t.depends_on) for t in existing_tasks
            }
            for tid, spec in zip(resolved_ids, specs, strict=True):
                full_graph[tid] = list(spec.depends_on)
            validate_dag(full_graph)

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
                    reason="task_created",
                    payload={"depends_on": list(spec.depends_on), "priority": spec.priority},
                    conn=conn,
                )
                created.append(record)
            return created

    def create_task(
        self,
        campaign_id: str,
        spec: TaskCreateSpec,
        *,
        task_id: Optional[str] = None,
    ) -> TaskRecord:
        """Atomically validate and create a single task in a campaign."""
        ids = None if task_id is None else [task_id]
        return self.create_tasks(campaign_id, [spec], task_ids=ids)[0]

    def transition_task(
        self,
        task_id: str,
        to_status: TaskStatus,
        *,
        reason: Optional[str] = None,
        result_summary: Optional[str] = None,
        last_error: Optional[str] = None,
        delta_steps: int = 0,
        delta_cost_usd: float = 0.0,
        payload: Optional[dict[str, Any]] = None,
    ) -> TaskRecord:
        """Execute a validated state transition and emit an immutable audit event."""
        if isinstance(delta_steps, bool) or not isinstance(delta_steps, int) or delta_steps < 0:
            raise ValueError("delta_steps must be a non-negative integer")
        if isinstance(delta_cost_usd, bool) or not isinstance(delta_cost_usd, (int, float)):
            raise ValueError("delta_cost_usd must be a non-negative finite number")
        cost_delta = float(delta_cost_usd)
        if not math.isfinite(cost_delta) or cost_delta < 0.0:
            raise ValueError("delta_cost_usd must be a non-negative finite number")
        if result_summary is not None and len(result_summary) > 800:
            raise ValueError("result_summary must be <= 800 characters")

        with self.db.transaction() as conn:
            task = self.db.get_task(task_id, conn=conn)
            if task is None:
                raise TaskNotFoundError(f"Task not found: {task_id!r}")

            if not is_valid_transition(task.status, to_status):
                raise InvalidTransitionError(
                    task_id,
                    task.status,
                    to_status,
                    reason="transition not permitted by state matrix",
                )

            now = _utc_now_iso()
            new_attempts = task.attempts
            started_at = task.started_at
            completed_at = task.completed_at
            effective_status = to_status
            event_type = "status_changed"
            event_payload: dict[str, Any] = {} if payload is None else dict(payload)

            if to_status is TaskStatus.RUNNING:
                if task.attempts >= task.max_attempts:
                    raise InvalidTransitionError(
                        task_id,
                        task.status,
                        to_status,
                        reason=f"max_attempts ({task.max_attempts}) reached",
                    )
                new_attempts = task.attempts + 1
                started_at = now
            elif to_status is TaskStatus.PENDING and task.attempts >= task.max_attempts:
                raise InvalidTransitionError(
                    task_id,
                    task.status,
                    to_status,
                    reason=f"max_attempts ({task.max_attempts}) reached",
                )
            elif to_status in _AUTO_EXHAUST_TARGETS and task.attempts >= task.max_attempts:
                effective_status = TaskStatus.EXHAUSTED
                event_type = "auto_exhausted"
                event_payload["requested_status"] = to_status.value

            if effective_status in TERMINAL_STATUSES:
                completed_at = now

            new_summary = (
                result_summary if result_summary is not None else task.result_summary
            )
            new_error = last_error if last_error is not None else task.last_error

            updated = self.db.update_task_state(
                task_id,
                status=effective_status,
                attempts=new_attempts,
                steps_used=task.steps_used + delta_steps,
                cost_used_usd=task.cost_used_usd + cost_delta,
                result_summary=new_summary,
                last_error=new_error,
                started_at=started_at,
                completed_at=completed_at,
                updated_at=now,
                conn=conn,
            )
            self.db.append_task_event(
                task.campaign_id,
                task_id,
                event_type,
                from_status=task.status,
                to_status=effective_status,
                reason=reason,
                payload=event_payload,
                conn=conn,
            )
            return updated

    def reconcile_interrupted_tasks(
        self,
        campaign_id: str,
        *,
        reason: str = "cold_restart_recovery",
    ) -> list[TaskRecord]:
        """Move tasks left in ``running`` after a crash to ``interrupted`` or ``exhausted``."""
        with self.db.transaction() as conn:
            campaign = self.db.get_campaign(campaign_id, conn=conn)
            if campaign is None:
                raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

            running_tasks = self.db.list_tasks(
                campaign_id, status=TaskStatus.RUNNING, limit=5000, conn=conn
            )
            reconciled: list[TaskRecord] = []
            now = _utc_now_iso()

            for task in running_tasks:
                if task.attempts >= task.max_attempts:
                    target = TaskStatus.EXHAUSTED
                    event_type = "reconciled_crash_exhausted"
                    completed_at: Optional[str] = now
                else:
                    target = TaskStatus.INTERRUPTED
                    event_type = "reconciled_crash"
                    completed_at = task.completed_at

                updated = self.db.update_task_state(
                    task.id,
                    status=target,
                    attempts=task.attempts,
                    steps_used=task.steps_used,
                    cost_used_usd=task.cost_used_usd,
                    result_summary=task.result_summary,
                    last_error=reason,
                    started_at=task.started_at,
                    completed_at=completed_at,
                    updated_at=now,
                    conn=conn,
                )
                self.db.append_task_event(
                    campaign_id,
                    task.id,
                    event_type,
                    from_status=TaskStatus.RUNNING,
                    to_status=target,
                    reason=reason,
                    payload={
                        "attempts": task.attempts,
                        "max_attempts": task.max_attempts,
                    },
                    conn=conn,
                )
                reconciled.append(updated)
            return reconciled

    def get_next_runnable_task(self, campaign_id: str) -> Optional[TaskRecord]:
        """Return the highest-priority runnable task with all dependencies completed.

        Selects tasks in ``pending`` or ``interrupted`` status where
        ``attempts < max_attempts`` and every ID in ``depends_on`` is
        ``completed`` in the same campaign. Ordered by
        ``priority DESC, created_at ASC, id ASC``.
        """
        tasks = self.db.list_tasks(campaign_id, limit=5000)
        if not tasks:
            return None

        status_by_id = {task.id: task.status for task in tasks}
        for task in tasks:
            if task.status not in _RUNNABLE_STATUSES:
                continue
            if task.attempts >= task.max_attempts:
                continue
            if all(
                status_by_id.get(dep) is TaskStatus.COMPLETED
                for dep in task.depends_on
            ):
                return task
        return None


__all__ = [
    "CampaignNotFoundError",
    "DependencyCycleError",
    "InvalidTransitionError",
    "OrchestratorStateError",
    "OrphanDependencyError",
    "TERMINAL_STATUSES",
    "TaskNotFoundError",
    "TaskStateMachine",
    "VALID_TRANSITIONS",
    "is_valid_transition",
    "validate_dag",
]
