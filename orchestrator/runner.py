"""Cold-resumable, fail-closed master campaign runner for Blackwall Phase 4."""

from __future__ import annotations

import logging
import math
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import Optional

from pentestagent.llm.budget import BudgetCircuitBreaker, BudgetExceededError
from pentestagent.store.sqlite_store import FactStore, redact_secrets_in_text

from .contracts import (
    CampaignRecord,
    CampaignSpec,
    CampaignStatus,
    StrategistAction,
    TaskRecord,
    WorkerStatus,
)
from .db import OrchestratorDB
from .snapshot import SnapshotBuilder
from .state_machine import (
    CampaignNotFoundError,
    OrchestratorStateError,
    TaskStateMachine,
)
from .strategist import Strategist, StrategistBudgetExceededError, StrategistSchemaError
from .worker import EphemeralWorker, WorkerBudgetExceededError

logger = logging.getLogger(__name__)

_TERMINAL_CAMPAIGN_STATUSES: frozenset[CampaignStatus] = frozenset(
    {CampaignStatus.COMPLETED, CampaignStatus.BUDGET_EXCEEDED, CampaignStatus.FAILED}
)


@dataclass(frozen=True)
class RunnerConfig:
    """Operational guardrails for ``CampaignRunner``."""

    max_planner_cycles: int = 20
    max_total_steps: Optional[int] = None
    max_cost_usd: Optional[float] = None
    max_empty_dispatches: int = 2
    replan_after_every_task: bool = False
    close_db_on_interrupt: bool = False
    reraise_interrupt: bool = False

    def __post_init__(self) -> None:
        if (
            isinstance(self.max_planner_cycles, bool)
            or not isinstance(self.max_planner_cycles, int)
            or self.max_planner_cycles < 1
        ):
            raise ValueError("max_planner_cycles must be a positive integer")
        if self.max_total_steps is not None and (
            isinstance(self.max_total_steps, bool)
            or not isinstance(self.max_total_steps, int)
            or self.max_total_steps < 1
        ):
            raise ValueError("max_total_steps must be a positive integer or None")
        if self.max_cost_usd is not None:
            if isinstance(self.max_cost_usd, bool) or not isinstance(
                self.max_cost_usd, (int, float)
            ):
                raise ValueError("max_cost_usd must be a positive finite number or None")
            val = float(self.max_cost_usd)
            if not math.isfinite(val) or val <= 0.0:
                raise ValueError("max_cost_usd must be a positive finite number or None")
        if (
            isinstance(self.max_empty_dispatches, bool)
            or not isinstance(self.max_empty_dispatches, int)
            or self.max_empty_dispatches < 1
        ):
            raise ValueError("max_empty_dispatches must be a positive integer")


@dataclass(frozen=True)
class CampaignRunResult:
    """Final or paused outcome returned by ``CampaignRunner``."""

    campaign: CampaignRecord
    planner_cycles: int
    tasks_executed: int
    stop_reason: str
    interrupted: bool = False


class CampaignRunner:
    """Coordinates ``SnapshotBuilder``, ``Strategist``, and ``EphemeralWorker``."""

    def __init__(
        self,
        *,
        db: OrchestratorDB,
        strategist: Strategist,
        worker: Optional[EphemeralWorker] = None,
        worker_factory: Optional[Callable[[TaskRecord], EphemeralWorker]] = None,
        state_machine: Optional[TaskStateMachine] = None,
        snapshot_builder: Optional[SnapshotBuilder] = None,
        fact_store: Optional[FactStore] = None,
        budget_breaker: Optional[BudgetCircuitBreaker] = None,
        config: Optional[RunnerConfig] = None,
    ) -> None:
        if worker is None and worker_factory is None:
            raise ValueError("CampaignRunner requires either worker or worker_factory")
        self.db = db
        self.strategist = strategist
        self.worker = worker
        self.worker_factory = worker_factory
        self.state_machine = state_machine if state_machine is not None else TaskStateMachine(db)
        self.fact_store = fact_store
        self.snapshot_builder = (
            snapshot_builder
            if snapshot_builder is not None
            else SnapshotBuilder(db, fact_store)
        )
        self.budget_breaker = budget_breaker
        self.config = config if config is not None else RunnerConfig()

    def _effective_limits(self, campaign: CampaignRecord) -> tuple[float, int]:
        eff_cost = campaign.max_cost_usd
        if self.config.max_cost_usd is not None:
            eff_cost = min(eff_cost, float(self.config.max_cost_usd))
        eff_steps = campaign.max_steps
        if self.config.max_total_steps is not None:
            eff_steps = min(eff_steps, self.config.max_total_steps)
        return eff_cost, eff_steps

    def _check_budget_exceeded(self, campaign: CampaignRecord) -> Optional[str]:
        eff_cost, eff_steps = self._effective_limits(campaign)
        if campaign.cost_used_usd >= eff_cost:
            return f"campaign_max_cost_exceeded (${campaign.cost_used_usd:.6f}/${eff_cost:.6f})"
        if campaign.steps_used >= eff_steps:
            return f"campaign_max_steps_exceeded ({campaign.steps_used}/{eff_steps})"
        if self.budget_breaker is not None and self.budget_breaker.is_exceeded():
            return self.budget_breaker.stop_reason() or "global_budget_breaker_exceeded"
        return None

    def _record_campaign_event(
        self,
        campaign_id: str,
        event_type: str,
        *,
        reason: str,
        anchor_task_id: Optional[str] = None,
        payload: Optional[dict[str, object]] = None,
    ) -> None:
        safe_reason = redact_secrets_in_text(reason)[:500]
        target_task_id = anchor_task_id
        if target_task_id is None:
            tasks = self.db.list_tasks(campaign_id, limit=5000)
            if tasks:
                latest = max(tasks, key=lambda t: (t.updated_at, t.id))
                target_task_id = latest.id
        if target_task_id is None:
            # Schema v1 FK requires task_events.task_id -> tasks(id).
            logger.info(
                "Campaign %s event=%s (no tasks yet): %s",
                campaign_id,
                event_type,
                safe_reason,
            )
            return
        task = self.db.get_task(target_task_id)
        status = task.status if task is not None else None
        self.db.append_task_event(
            campaign_id,
            target_task_id,
            event_type,
            from_status=status,
            to_status=status,
            reason=safe_reason,
            payload=payload,
        )

    def _safe_wal_checkpoint(self) -> None:
        if not self.db.db_path.exists():
            return
        try:
            conn = sqlite3.connect(
                str(self.db.db_path),
                timeout=max(1.0, self.db.busy_timeout_ms / 1000.0),
                isolation_level=None,
            )
            try:
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            finally:
                conn.close()
        except sqlite3.Error as exc:
            logger.warning("WAL checkpoint failed for %s: %s", self.db.db_path, exc)

    def _resolve_worker(self, task: TaskRecord) -> EphemeralWorker:
        if self.worker_factory is not None:
            return self.worker_factory(task)
        if self.worker is None:
            raise RuntimeError("No worker configured for CampaignRunner")
        return self.worker

    def _finalize_campaign(
        self,
        *,
        campaign_id: str,
        status: CampaignStatus,
        event_type: str,
        stop_reason: str,
        planner_cycles: int,
        tasks_executed: int,
        anchor_task_id: Optional[str] = None,
        interrupted: bool = False,
    ) -> CampaignRunResult:
        updated = self.db.update_campaign_status(campaign_id, status)
        self._record_campaign_event(
            campaign_id,
            event_type,
            reason=stop_reason,
            anchor_task_id=anchor_task_id,
            payload={
                "campaign_status": status.value,
                "planner_cycles": planner_cycles,
                "tasks_executed": tasks_executed,
            },
        )
        return CampaignRunResult(
            campaign=updated,
            planner_cycles=planner_cycles,
            tasks_executed=tasks_executed,
            stop_reason=stop_reason,
            interrupted=interrupted,
        )

    async def start_campaign(
        self,
        spec: CampaignSpec,
        *,
        campaign_id: Optional[str] = None,
    ) -> CampaignRunResult:
        """Create a new campaign record and run the orchestration loop."""
        campaign = self.db.create_campaign(spec, campaign_id=campaign_id)
        return await self._run_loop(campaign.id)

    async def resume_campaign(self, campaign_id: str) -> CampaignRunResult:
        """Resume an existing campaign from SQLite after pause or crash."""
        campaign = self.db.get_campaign(campaign_id)
        if campaign is None:
            raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")
        if campaign.status in _TERMINAL_CAMPAIGN_STATUSES:
            return CampaignRunResult(
                campaign=campaign,
                planner_cycles=0,
                tasks_executed=0,
                stop_reason=f"campaign_already_terminal:{campaign.status.value}",
                interrupted=False,
            )
        if campaign.status is CampaignStatus.PAUSED:
            self.db.update_campaign_status(campaign_id, CampaignStatus.RUNNING)
        return await self._run_loop(campaign_id)

    async def _run_loop(self, campaign_id: str) -> CampaignRunResult:
        reconciled = self.state_machine.reconcile_interrupted_tasks(
            campaign_id, reason="cold_restart_recovery"
        )
        if reconciled:
            logger.info(
                "Reconciled %d interrupted running task(s) for campaign %s",
                len(reconciled),
                campaign_id,
            )

        planner_cycles = 0
        tasks_executed = 0
        empty_dispatches = 0
        needs_replan = False
        last_task_id: Optional[str] = reconciled[-1].id if reconciled else None

        try:
            while True:
                campaign = self.db.get_campaign(campaign_id)
                if campaign is None:
                    raise CampaignNotFoundError(f"Campaign not found: {campaign_id!r}")

                budget_reason = self._check_budget_exceeded(campaign)
                if budget_reason is not None:
                    return self._finalize_campaign(
                        campaign_id=campaign_id,
                        status=CampaignStatus.BUDGET_EXCEEDED,
                        event_type="campaign_budget_exceeded",
                        stop_reason=budget_reason,
                        planner_cycles=planner_cycles,
                        tasks_executed=tasks_executed,
                        anchor_task_id=last_task_id,
                    )

                next_task = self.state_machine.get_next_runnable_task(campaign_id)

                if next_task is None or needs_replan:
                    if planner_cycles >= self.config.max_planner_cycles:
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.FAILED,
                            event_type="campaign_aborted",
                            stop_reason=(
                                f"max_planner_cycles_exceeded "
                                f"({planner_cycles}/{self.config.max_planner_cycles})"
                            ),
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )

                    planner_cycles += 1
                    snapshot = self.snapshot_builder.build_strategist_snapshot(
                        campaign_id,
                        planner_cycle=planner_cycles,
                        max_planner_cycles=self.config.max_planner_cycles,
                    )

                    try:
                        outcome = await self.strategist.plan_and_apply(
                            campaign_id, snapshot.text
                        )
                    except StrategistBudgetExceededError as exc:
                        if exc.llm_calls > 0 or exc.cost_used_usd > 0.0:
                            self.db.record_campaign_usage(
                                campaign_id,
                                delta_steps=exc.llm_calls,
                                delta_cost_usd=exc.cost_used_usd,
                            )
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.BUDGET_EXCEEDED,
                            event_type="campaign_budget_exceeded",
                            stop_reason=f"strategist_budget_exceeded: {exc.reason}",
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )
                    except BudgetExceededError as exc:
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.BUDGET_EXCEEDED,
                            event_type="campaign_budget_exceeded",
                            stop_reason=f"strategist_budget_exceeded: {exc.reason}",
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )
                    except StrategistSchemaError as exc:
                        if exc.llm_calls > 0 or exc.cost_used_usd > 0.0:
                            self.db.record_campaign_usage(
                                campaign_id,
                                delta_steps=exc.llm_calls,
                                delta_cost_usd=exc.cost_used_usd,
                            )
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.FAILED,
                            event_type="strategist_failed",
                            stop_reason=f"strategist_schema_error: {exc}",
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )
                    except OrchestratorStateError as exc:
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.FAILED,
                            event_type="strategist_failed",
                            stop_reason=f"strategist_state_error: {exc}",
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )

                    self.db.record_campaign_usage(
                        campaign_id,
                        delta_steps=outcome.llm_calls,
                        delta_cost_usd=outcome.cost_used_usd,
                    )
                    if outcome.created_tasks:
                        last_task_id = outcome.created_tasks[-1].id

                    needs_replan = False

                    if outcome.decision.action is StrategistAction.FINISH:
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.COMPLETED,
                            event_type="campaign_completed",
                            stop_reason=f"strategist_finish: {outcome.decision.rationale}",
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )

                    if outcome.decision.action is StrategistAction.ABORT:
                        return self._finalize_campaign(
                            campaign_id=campaign_id,
                            status=CampaignStatus.FAILED,
                            event_type="campaign_aborted",
                            stop_reason=f"strategist_abort: {outcome.decision.rationale}",
                            planner_cycles=planner_cycles,
                            tasks_executed=tasks_executed,
                            anchor_task_id=last_task_id,
                        )

                    # Re-check global budget before dispatching a worker.
                    refreshed = self.db.get_campaign(campaign_id)
                    if refreshed is not None:
                        post_plan_budget = self._check_budget_exceeded(refreshed)
                        if post_plan_budget is not None:
                            return self._finalize_campaign(
                                campaign_id=campaign_id,
                                status=CampaignStatus.BUDGET_EXCEEDED,
                                event_type="campaign_budget_exceeded",
                                stop_reason=post_plan_budget,
                                planner_cycles=planner_cycles,
                                tasks_executed=tasks_executed,
                                anchor_task_id=last_task_id,
                            )

                    next_task = self.state_machine.get_next_runnable_task(campaign_id)
                    if next_task is None:
                        empty_dispatches += 1
                        if empty_dispatches >= self.config.max_empty_dispatches:
                            return self._finalize_campaign(
                                campaign_id=campaign_id,
                                status=CampaignStatus.FAILED,
                                event_type="campaign_aborted",
                                stop_reason=(
                                    f"deadlock_no_runnable_tasks "
                                    f"(empty_dispatches={empty_dispatches})"
                                ),
                                planner_cycles=planner_cycles,
                                tasks_executed=tasks_executed,
                                anchor_task_id=last_task_id,
                            )
                        continue
                    empty_dispatches = 0

                # Dispatch EphemeralWorker with strictly bounded host-focused context.
                worker_ctx = self.snapshot_builder.build_worker_context(
                    campaign_id, next_task
                )
                active_worker = self._resolve_worker(next_task)
                last_task_id = next_task.id

                try:
                    worker_result = await active_worker.run(
                        next_task, initial_context=worker_ctx.text
                    )
                except WorkerBudgetExceededError as exc:
                    tasks_executed += 1
                    self.db.record_campaign_usage(
                        campaign_id,
                        delta_steps=exc.worker_result.steps_used,
                        delta_cost_usd=exc.worker_result.cost_used_usd,
                    )
                    return self._finalize_campaign(
                        campaign_id=campaign_id,
                        status=CampaignStatus.BUDGET_EXCEEDED,
                        event_type="campaign_budget_exceeded",
                        stop_reason=f"worker_budget_exceeded: {exc.reason}",
                        planner_cycles=planner_cycles,
                        tasks_executed=tasks_executed,
                        anchor_task_id=exc.task_id,
                    )

                tasks_executed += 1
                self.db.record_campaign_usage(
                    campaign_id,
                    delta_steps=worker_result.steps_used,
                    delta_cost_usd=worker_result.cost_used_usd,
                )
                self._record_campaign_event(
                    campaign_id,
                    "runner_task_completed",
                    reason=worker_result.summary,
                    anchor_task_id=next_task.id,
                    payload={
                        "worker_status": worker_result.status.value,
                        "steps_used": worker_result.steps_used,
                        "cost_used_usd": worker_result.cost_used_usd,
                        "new_facts_count": worker_result.new_facts_count,
                    },
                )

                needs_replan = (
                    self.config.replan_after_every_task
                    or worker_result.status is not WorkerStatus.COMPLETED
                    or worker_result.new_facts_count > 0
                    or bool(worker_result.suggested_next_vectors)
                )

        except KeyboardInterrupt:
            interrupted_tasks = self.state_machine.reconcile_interrupted_tasks(
                campaign_id, reason="keyboard_interrupt"
            )
            anchor = interrupted_tasks[-1].id if interrupted_tasks else last_task_id
            result = self._finalize_campaign(
                campaign_id=campaign_id,
                status=CampaignStatus.PAUSED,
                event_type="campaign_paused",
                stop_reason="keyboard_interrupt",
                planner_cycles=planner_cycles,
                tasks_executed=tasks_executed,
                anchor_task_id=anchor,
                interrupted=True,
            )
            if self.config.close_db_on_interrupt:
                self.db.close()
            else:
                self._safe_wal_checkpoint()
            if self.config.reraise_interrupt:
                raise
            return result


__all__ = [
    "CampaignRunResult",
    "CampaignRunner",
    "RunnerConfig",
]
