"""State machine, DAG validation, crash reconciliation, and scheduler tests."""

from __future__ import annotations

import pytest

from orchestrator.contracts import CampaignRecord, TaskStatus
from orchestrator.db import OrchestratorDB
from orchestrator.state_machine import (
    TERMINAL_STATUSES,
    VALID_TRANSITIONS,
    CampaignNotFoundError,
    DependencyCycleError,
    InvalidTransitionError,
    OrphanDependencyError,
    TaskNotFoundError,
    TaskStateMachine,
    is_valid_transition,
    validate_dag,
)

from .conftest import make_task_spec


class TestTransitionMatrix:
    @pytest.mark.parametrize("from_status", list(TaskStatus))
    @pytest.mark.parametrize("to_status", list(TaskStatus))
    def test_exhaustive_transition_matrix(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
        from_status: TaskStatus,
        to_status: TaskStatus,
    ) -> None:
        expected_allowed = to_status in VALID_TRANSITIONS[from_status]
        assert is_valid_transition(from_status, to_status) is expected_allowed

        task = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=3)
        )
        # Move task to the target starting state cleanly.
        if from_status is TaskStatus.RUNNING:
            task = state_machine.transition_task(task.id, TaskStatus.RUNNING)
        elif from_status is TaskStatus.COMPLETED:
            state_machine.transition_task(task.id, TaskStatus.RUNNING)
            task = state_machine.transition_task(task.id, TaskStatus.COMPLETED)
        elif from_status is TaskStatus.FAILED:
            state_machine.transition_task(task.id, TaskStatus.RUNNING)
            task = state_machine.transition_task(task.id, TaskStatus.FAILED)
        elif from_status is TaskStatus.STUCK:
            state_machine.transition_task(task.id, TaskStatus.RUNNING)
            task = state_machine.transition_task(task.id, TaskStatus.STUCK)
        elif from_status is TaskStatus.EXHAUSTED:
            state_machine.transition_task(task.id, TaskStatus.RUNNING)
            task = state_machine.transition_task(task.id, TaskStatus.EXHAUSTED)
        elif from_status is TaskStatus.INTERRUPTED:
            state_machine.transition_task(task.id, TaskStatus.RUNNING)
            task = state_machine.transition_task(task.id, TaskStatus.INTERRUPTED)
        elif from_status is TaskStatus.CANCELLED:
            task = state_machine.transition_task(task.id, TaskStatus.CANCELLED)

        assert task.status is from_status

        if expected_allowed:
            updated = state_machine.transition_task(task.id, to_status, reason="matrix-test")
            assert updated.status is to_status
        else:
            with pytest.raises(InvalidTransitionError) as exc_info:
                state_machine.transition_task(task.id, to_status, reason="matrix-test")
            assert exc_info.value.from_status is from_status
            assert exc_info.value.to_status is to_status
            still_there = orch_db.get_task(task.id)
            assert still_there is not None and still_there.status is from_status

    def test_terminal_states_have_no_outgoing_transitions(self) -> None:
        assert TERMINAL_STATUSES == {
            TaskStatus.COMPLETED,
            TaskStatus.EXHAUSTED,
            TaskStatus.CANCELLED,
        }
        for terminal in TERMINAL_STATUSES:
            assert VALID_TRANSITIONS[terminal] == frozenset()


class TestAttemptsAndAutoExhaustion:
    def test_auto_exhaustion_on_failed_and_stuck_at_max_attempts(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        task = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=2)
        )
        assert task.attempts == 0

        # Attempt 1 -> failed stays failed because attempts (1) < max_attempts (2)
        running1 = state_machine.transition_task(task.id, TaskStatus.RUNNING)
        assert running1.attempts == 1
        assert running1.started_at is not None

        failed1 = state_machine.transition_task(
            task.id, TaskStatus.FAILED, last_error="timeout", delta_steps=3, delta_cost_usd=0.2
        )
        assert failed1.status is TaskStatus.FAILED
        assert failed1.attempts == 1
        assert failed1.steps_used == 3
        assert failed1.cost_used_usd == pytest.approx(0.2)

        # Explicit re-queue to pending -> attempt 2
        requeued = state_machine.transition_task(task.id, TaskStatus.PENDING, reason="retry")
        assert requeued.status is TaskStatus.PENDING
        running2 = state_machine.transition_task(task.id, TaskStatus.RUNNING)
        assert running2.attempts == 2

        # Attempt 2 -> stuck automatically becomes exhausted
        exhausted = state_machine.transition_task(
            task.id, TaskStatus.STUCK, last_error="loop detected", delta_steps=2, delta_cost_usd=0.1
        )
        assert exhausted.status is TaskStatus.EXHAUSTED
        assert exhausted.completed_at is not None
        assert exhausted.steps_used == 5
        assert exhausted.cost_used_usd == pytest.approx(0.3)

        events = orch_db.list_task_events(created_campaign.id, task_id=task.id)
        last_event = events[-1]
        assert last_event.event_type == "auto_exhausted"
        assert last_event.from_status is TaskStatus.RUNNING
        assert last_event.to_status is TaskStatus.EXHAUSTED
        assert last_event.payload.get("requested_status") == "stuck"

    def test_cannot_requeue_or_run_when_attempts_exhausted(
        self,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        task = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=1)
        )
        state_machine.transition_task(task.id, TaskStatus.RUNNING)
        exhausted = state_machine.transition_task(task.id, TaskStatus.FAILED)
        assert exhausted.status is TaskStatus.EXHAUSTED

        with pytest.raises(InvalidTransitionError):
            state_machine.transition_task(task.id, TaskStatus.PENDING)
        with pytest.raises(InvalidTransitionError):
            state_machine.transition_task(task.id, TaskStatus.RUNNING)

    def test_missing_campaign_and_task_errors(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        assert state_machine.create_tasks(created_campaign.id, []) == []
        assert state_machine.get_next_runnable_task(created_campaign.id) is None

        with pytest.raises(CampaignNotFoundError):
            state_machine.create_task("no-such-camp", make_task_spec())
        with pytest.raises(CampaignNotFoundError):
            state_machine.reconcile_interrupted_tasks("no-such-camp")
        with pytest.raises(TaskNotFoundError):
            state_machine.transition_task("no-such-task", TaskStatus.RUNNING)

        with pytest.raises(ValueError, match="length"):
            state_machine.create_tasks(
                created_campaign.id, [make_task_spec()], task_ids=["a", "b"]
            )
        with pytest.raises(ValueError, match="unique"):
            state_machine.create_tasks(
                created_campaign.id,
                [make_task_spec(), make_task_spec()],
                task_ids=["dup", "dup"],
            )
        with pytest.raises(ValueError, match="empty"):
            state_machine.create_tasks(
                created_campaign.id, [make_task_spec()], task_ids=["  "]
            )

        t = state_machine.create_task(created_campaign.id, make_task_spec(max_attempts=1))
        with pytest.raises(ValueError, match="delta_steps"):
            state_machine.transition_task(t.id, TaskStatus.RUNNING, delta_steps=-1)
        with pytest.raises(ValueError, match="delta_cost_usd"):
            state_machine.transition_task(t.id, TaskStatus.RUNNING, delta_cost_usd=-0.5)
        with pytest.raises(ValueError, match="delta_cost_usd"):
            state_machine.transition_task(t.id, TaskStatus.RUNNING, delta_cost_usd=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="result_summary"):
            state_machine.transition_task(
                t.id, TaskStatus.RUNNING, result_summary="x" * 801
            )

        # Simulate a corrupted interrupted task that already hit max_attempts.
        orch_db.update_task_state(
            t.id,
            status=TaskStatus.INTERRUPTED,
            attempts=1,
            steps_used=0,
            cost_used_usd=0.0,
            result_summary=None,
            last_error=None,
            started_at=None,
            completed_at=None,
        )
        assert state_machine.get_next_runnable_task(created_campaign.id) is None
        with pytest.raises(InvalidTransitionError, match="max_attempts"):
            state_machine.transition_task(t.id, TaskStatus.RUNNING)
        with pytest.raises(InvalidTransitionError, match="max_attempts"):
            state_machine.transition_task(t.id, TaskStatus.PENDING)


class TestDagValidation:
    def test_self_reference_cycle_rejected(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        with pytest.raises(DependencyCycleError) as exc_info:
            state_machine.create_task(
                created_campaign.id,
                make_task_spec(depends_on=["task-self"]),
                task_id="task-self",
            )
        assert "task-self" in exc_info.value.cycle
        assert orch_db.list_tasks(created_campaign.id) == []

    def test_direct_and_indirect_cycles_rejected_atomically(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        with pytest.raises(DependencyCycleError):
            state_machine.create_tasks(
                created_campaign.id,
                [
                    make_task_spec(depends_on=["B"]),
                    make_task_spec(depends_on=["A"]),
                ],
                task_ids=["A", "B"],
            )
        assert orch_db.list_tasks(created_campaign.id) == []

        with pytest.raises(DependencyCycleError) as exc_info:
            state_machine.create_tasks(
                created_campaign.id,
                [
                    make_task_spec(depends_on=["C"]),
                    make_task_spec(depends_on=["A"]),
                    make_task_spec(depends_on=["B"]),
                ],
                task_ids=["A", "B", "C"],
            )
        assert set(exc_info.value.cycle) == {"A", "B", "C"}
        assert orch_db.list_tasks(created_campaign.id) == []

    def test_orphan_and_cross_campaign_dependencies_rejected(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
        sample_campaign_spec,
    ) -> None:
        with pytest.raises(OrphanDependencyError) as missing_exc:
            state_machine.create_task(
                created_campaign.id,
                make_task_spec(depends_on=["does-not-exist"]),
                task_id="orphan-task",
            )
        assert missing_exc.value.missing_dependencies == ["does-not-exist"]
        assert missing_exc.value.cross_campaign_dependencies == []

        other_camp = orch_db.create_campaign(sample_campaign_spec)
        other_task = state_machine.create_task(
            other_camp.id, make_task_spec(), task_id="other-camp-task"
        )
        with pytest.raises(OrphanDependencyError) as cross_exc:
            state_machine.create_task(
                created_campaign.id,
                make_task_spec(depends_on=[other_task.id]),
                task_id="cross-task",
            )
        assert cross_exc.value.cross_campaign_dependencies == [other_task.id]
        assert orch_db.list_tasks(created_campaign.id) == []

    def test_deep_acyclic_chain_uses_iterative_dfs_without_recursion_error(self) -> None:
        depth = 1500
        graph = {f"n{i}": [f"n{i - 1}"] if i > 0 else [] for i in range(depth)}
        validate_dag(graph)

        # Inject a back-edge closing the 1500-node cycle.
        graph["n0"] = [f"n{depth - 1}"]
        with pytest.raises(DependencyCycleError):
            validate_dag(graph)


class TestCrashReconciliationAndScheduler:
    def test_reconcile_interrupted_tasks_respects_max_attempts_and_is_idempotent(
        self,
        orch_db: OrchestratorDB,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        t_retry = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=3), task_id="t-retry"
        )
        t_exhaust = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=1), task_id="t-exhaust"
        )
        t_pending = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=2), task_id="t-pending"
        )
        t_done = state_machine.create_task(
            created_campaign.id, make_task_spec(max_attempts=2), task_id="t-done"
        )

        state_machine.transition_task(t_retry.id, TaskStatus.RUNNING)
        state_machine.transition_task(t_exhaust.id, TaskStatus.RUNNING)
        state_machine.transition_task(t_done.id, TaskStatus.RUNNING)
        state_machine.transition_task(t_done.id, TaskStatus.COMPLETED)

        reconciled = state_machine.reconcile_interrupted_tasks(created_campaign.id)
        by_id = {t.id: t for t in reconciled}
        assert set(by_id.keys()) == {"t-retry", "t-exhaust"}
        assert by_id["t-retry"].status is TaskStatus.INTERRUPTED
        assert by_id["t-exhaust"].status is TaskStatus.EXHAUSTED
        assert by_id["t-exhaust"].completed_at is not None

        assert orch_db.get_task(t_pending.id).status is TaskStatus.PENDING  # type: ignore[union-attr]
        assert orch_db.get_task(t_done.id).status is TaskStatus.COMPLETED  # type: ignore[union-attr]

        retry_events = orch_db.list_task_events(created_campaign.id, task_id="t-retry")
        exhaust_events = orch_db.list_task_events(created_campaign.id, task_id="t-exhaust")
        assert retry_events[-1].event_type == "reconciled_crash"
        assert exhaust_events[-1].event_type == "reconciled_crash_exhausted"

        # Second pass must be idempotent.
        assert state_machine.reconcile_interrupted_tasks(created_campaign.id) == []

    def test_get_next_runnable_task_ordering_dependencies_and_interrupted(
        self,
        state_machine: TaskStateMachine,
        created_campaign: CampaignRecord,
    ) -> None:
        state_machine.create_tasks(
            created_campaign.id,
            [
                make_task_spec(priority=50),
                make_task_spec(priority=90),
                make_task_spec(priority=50),
                make_task_spec(priority=100, depends_on=["t-high"]),
            ],
            task_ids=["t-med-1", "t-high", "t-med-2", "t-blocked"],
        )

        # Highest priority unblocked task runs first; t-blocked awaits t-high.
        first = state_machine.get_next_runnable_task(created_campaign.id)
        assert first is not None and first.id == "t-high"

        # Crash t-high once (attempts 1 < max_attempts 3) -> still runnable as interrupted!
        state_machine.transition_task("t-high", TaskStatus.RUNNING)
        state_machine.transition_task("t-high", TaskStatus.INTERRUPTED)
        retry = state_machine.get_next_runnable_task(created_campaign.id)
        assert retry is not None and retry.id == "t-high"
        assert retry.status is TaskStatus.INTERRUPTED

        # Complete t-high -> unlocks t-blocked (priority 100).
        state_machine.transition_task("t-high", TaskStatus.RUNNING)
        state_machine.transition_task("t-high", TaskStatus.COMPLETED)
        second = state_machine.get_next_runnable_task(created_campaign.id)
        assert second is not None and second.id == "t-blocked"

        # Cancel t-blocked -> deterministic tie-break on created_at ASC, id ASC.
        state_machine.transition_task("t-blocked", TaskStatus.CANCELLED)
        third = state_machine.get_next_runnable_task(created_campaign.id)
        assert third is not None and third.id == "t-med-1"

        # Failed task is NOT auto-selected without explicit transition to pending.
        state_machine.transition_task("t-med-1", TaskStatus.RUNNING)
        state_machine.transition_task("t-med-1", TaskStatus.FAILED)
        fourth = state_machine.get_next_runnable_task(created_campaign.id)
        assert fourth is not None and fourth.id == "t-med-2"

        state_machine.transition_task("t-med-2", TaskStatus.RUNNING)
        state_machine.transition_task("t-med-2", TaskStatus.COMPLETED)
        assert state_machine.get_next_runnable_task(created_campaign.id) is None
