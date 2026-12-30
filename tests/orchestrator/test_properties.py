"""Hypothesis property-based tests for orchestrator contracts, DAGs, and state machine."""

from __future__ import annotations

import math
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

from orchestrator.contracts import (
    CampaignSpec,
    StrategistDecision,
    TaskCreateSpec,
    TaskStatus,
    WorkerResult,
)
from orchestrator.db import OrchestratorDB
from orchestrator.state_machine import (
    TERMINAL_STATUSES,
    DependencyCycleError,
    InvalidTransitionError,
    TaskStateMachine,
    validate_dag,
)

from .conftest import make_task_spec


@st.composite
def _dag_strategy(
    draw: st.DrawFn, min_nodes: int = 1, max_nodes: int = 12
) -> dict[str, list[str]]:
    """Generate random acyclic graphs by allowing edges only to earlier indices."""
    size = draw(st.integers(min_value=min_nodes, max_value=max_nodes))
    graph: dict[str, list[str]] = {}
    for i in range(size):
        if i == 0:
            deps: list[str] = []
        else:
            earlier = [f"n{j}" for j in range(i)]
            deps = draw(
                st.lists(
                    st.sampled_from(earlier),
                    unique=True,
                    max_size=min(4, len(earlier)),
                )
            )
        graph[f"n{i}"] = deps
    return graph


def _create_ephemeral_sm(tmp_dir: Path) -> tuple[OrchestratorDB, TaskStateMachine, str]:
    db = OrchestratorDB(tmp_dir / "prop.db")
    camp = db.create_campaign(
        CampaignSpec(
            name="PropCamp",
            objective="Property-based test campaign",
            target_scope=["10.0.0.1"],
            max_cost_usd=10.0,
        )
    )
    return db, TaskStateMachine(db), camp.id


class TestDagProperties:
    @staticmethod
    @settings(max_examples=50, deadline=None)
    @given(graph=_dag_strategy(min_nodes=1, max_nodes=12))
    def test_random_acyclic_dags_validate_and_drain_without_deadlock(
        graph: dict[str, list[str]],
    ) -> None:
        validate_dag(graph)
        with tempfile.TemporaryDirectory() as tmp:
            db, sm, camp_id = _create_ephemeral_sm(Path(tmp))
            try:
                node_ids = list(graph.keys())
                specs = [
                    make_task_spec(depends_on=graph[nid], priority=(idx % 100) + 1)
                    for idx, nid in enumerate(node_ids)
                ]
                sm.create_tasks(camp_id, specs, task_ids=node_ids)

                completed: list[str] = []
                for _ in range(len(node_ids)):
                    nxt = sm.get_next_runnable_task(camp_id)
                    assert nxt is not None
                    sm.transition_task(nxt.id, TaskStatus.RUNNING)
                    sm.transition_task(nxt.id, TaskStatus.COMPLETED)
                    completed.append(nxt.id)

                assert len(completed) == len(node_ids)
                assert set(completed) == set(node_ids)
                assert sm.get_next_runnable_task(camp_id) is None
            finally:
                db.close()

    @staticmethod
    @settings(max_examples=50, deadline=None)
    @given(data=st.data(), graph=_dag_strategy(min_nodes=1, max_nodes=10))
    def test_injecting_back_edge_or_self_loop_always_raises_cycle_error(
        data: st.DataObject, graph: dict[str, list[str]]
    ) -> None:
        node_ids = list(graph.keys())
        src_idx = data.draw(st.integers(min_value=0, max_value=len(node_ids) - 1))
        dst_idx = data.draw(st.integers(min_value=src_idx, max_value=len(node_ids) - 1))
        src_id = node_ids[src_idx]
        dst_id = node_ids[dst_idx]

        # Build a guaranteed cycle: src -> dst -> ... -> src (or self-loop).
        mutated = {k: list(v) for k, v in graph.items()}
        if src_id == dst_id:
            mutated[src_id] = list(dict.fromkeys([*mutated[src_id], src_id]))
        else:
            # Ensure a chain dst -> ... -> src exists, then add back-edge src -> dst.
            for idx in range(dst_idx, src_idx, -1):
                cur = node_ids[idx]
                prev = node_ids[idx - 1]
                if prev not in mutated[cur]:
                    mutated[cur].append(prev)
            if dst_id not in mutated[src_id]:
                mutated[src_id].append(dst_id)

        with pytest.raises(DependencyCycleError):
            validate_dag(mutated)

        with tempfile.TemporaryDirectory() as tmp:
            db, sm, camp_id = _create_ephemeral_sm(Path(tmp))
            try:
                specs = [make_task_spec(depends_on=mutated[nid]) for nid in node_ids]
                with pytest.raises(DependencyCycleError):
                    sm.create_tasks(camp_id, specs, task_ids=node_ids)
                assert db.list_tasks(camp_id) == []
            finally:
                db.close()


class TestStateMachineProperties:
    @staticmethod
    @settings(max_examples=50, deadline=None)
    @given(
        max_attempts=st.integers(min_value=1, max_value=5),
        targets=st.lists(st.sampled_from(list(TaskStatus)), min_size=1, max_size=25),
    )
    def test_random_transition_sequences_preserve_invariants(
        max_attempts: int, targets: list[TaskStatus]
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, sm, camp_id = _create_ephemeral_sm(Path(tmp))
            try:
                task = sm.create_task(
                    camp_id, make_task_spec(max_attempts=max_attempts), task_id="t-prop"
                )
                prev_status = task.status
                prev_attempts = task.attempts
                accepted_count = 1  # initial "created" event

                for target in targets:
                    if prev_status in TERMINAL_STATUSES:
                        with pytest.raises(InvalidTransitionError):
                            sm.transition_task(task.id, target)
                        current = db.get_task(task.id)
                        assert current is not None
                        assert current.status is prev_status
                        assert current.attempts == prev_attempts
                        continue

                    try:
                        updated = sm.transition_task(task.id, target)
                    except InvalidTransitionError:
                        current = db.get_task(task.id)
                        assert current is not None
                        assert current.status is prev_status
                        assert current.attempts == prev_attempts
                    else:
                        accepted_count += 1
                        assert updated.attempts >= prev_attempts
                        assert 0 <= updated.attempts <= max_attempts
                        prev_status = updated.status
                        prev_attempts = updated.attempts

                events = db.list_task_events(camp_id, task_id=task.id)
                assert len(events) == accepted_count
            finally:
                db.close()


_bad_number = st.one_of(
    st.booleans(),
    st.just(math.nan),
    st.just(math.inf),
    st.just(-math.inf),
    st.just("42"),
    st.just("1.5"),
)


class TestContractFuzzProperties:
    @staticmethod
    @settings(max_examples=50, deadline=None)
    @given(
        extra_key=st.text(min_size=1, max_size=20).filter(
            lambda k: k not in set(TaskCreateSpec.model_fields.keys())
        ),
        bad_val=_bad_number,
    )
    def test_task_create_spec_rejects_extra_keys_and_coercion(
        extra_key: str, bad_val: Any
    ) -> None:
        base = make_task_spec().model_dump()
        with pytest.raises(ValidationError):
            TaskCreateSpec(**{**base, extra_key: "unexpected"})
        with pytest.raises(ValidationError):
            TaskCreateSpec(**{**base, "priority": bad_val})
        with pytest.raises(ValidationError):
            TaskCreateSpec(**{**base, "max_cost_usd": bad_val})

    @staticmethod
    @settings(max_examples=50, deadline=None)
    @given(
        extra_key=st.text(min_size=1, max_size=20).filter(
            lambda k: k not in set(StrategistDecision.model_fields.keys())
        ),
        bad_prio=st.one_of(
            st.integers(max_value=0),
            st.integers(min_value=101),
            st.booleans(),
            st.just("50"),
        ),
    )
    def test_strategist_decision_rejects_extra_and_bad_reprioritize(
        extra_key: str, bad_prio: Any
    ) -> None:
        with pytest.raises(ValidationError):
            StrategistDecision(
                **{
                    "action": "finish",
                    "rationale": "done",
                    extra_key: 1,
                }
            )
        with pytest.raises(ValidationError):
            StrategistDecision(
                action="dispatch",  # type: ignore[arg-type]
                rationale="bad prio",
                reprioritize={"t1": bad_prio},
            )

    @staticmethod
    @settings(max_examples=50, deadline=None)
    @given(
        extra_key=st.text(min_size=1, max_size=20).filter(
            lambda k: k not in set(WorkerResult.model_fields.keys())
        ),
        bad_cost=_bad_number,
    )
    def test_worker_result_rejects_extra_keys_and_bad_cost(
        extra_key: str, bad_cost: Any
    ) -> None:
        base: dict[str, Any] = {
            "status": "completed",
            "summary": "ok",
            "new_facts_count": 0,
            "steps_used": 1,
            "cost_used_usd": 0.0,
        }
        with pytest.raises(ValidationError):
            WorkerResult(**{**base, extra_key: "unexpected"})
        with pytest.raises(ValidationError):
            WorkerResult(**{**base, "cost_used_usd": bad_cost})
