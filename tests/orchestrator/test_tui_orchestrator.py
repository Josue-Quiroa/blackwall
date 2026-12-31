"""TDD tests for decoupled TUI campaign state, rendering, live runner events, and adapter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from orchestrator import (
    ArtifactStore,
    CampaignEvent,
    CampaignEventType,
    CampaignRunner,
    CampaignSpec,
    CampaignUIState,
    OrchestratorDB,
    SnapshotBuilder,
    Strategist,
    TaskStateMachine,
    WorkerConfig,
    build_profiled_worker_factory,
    render_campaign_panel,
    render_campaign_status_line,
)
from pentestagent.interface.tui import COMMAND_SIGNATURES, PentestAgentTUI
from tests.orchestrator.test_e2e_mocked import (
    ScriptedLLMProvider,
    _FakeRuntime,
    _resp,
    _task_spec_json,
    _worker_done_json,
)


def test_tui_state_tracks_start_progress_stuck_budget_and_completion() -> None:
    state = CampaignUIState()

    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.CAMPAIGN_STARTED,
            campaign_id="camp_1",
            campaign_status="running",
            campaign_steps=0,
            campaign_max_steps=100,
            campaign_cost_usd=0.0,
            campaign_max_cost_usd=10.0,
            queue_counts={"pending": 2, "completed": 0, "stuck": 0, "exhausted": 0},
            message="Campaign started",
        )
    )
    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.TASK_DISPATCHED,
            campaign_id="camp_1",
            campaign_status="running",
            task_id="task_1",
            phase="web",
            tool_profile="web",
            attempts=1,
            max_attempts=3,
            task_steps=0,
            task_max_steps=15,
            task_cost_usd=0.0,
            task_max_cost_usd=2.0,
            campaign_steps=1,
            campaign_max_steps=100,
            campaign_cost_usd=0.10,
            campaign_max_cost_usd=10.0,
            queue_counts={"pending": 1, "running": 1, "completed": 0, "stuck": 0, "exhausted": 0},
            message="Dispatched task_1",
        )
    )

    panel_running = render_campaign_panel(state).plain
    assert "task_1" in panel_running
    assert "web" in panel_running
    assert "1/3" in panel_running
    assert "0/15" in panel_running
    assert "1/100" in panel_running
    assert "0.10" in panel_running
    assert "10.00" in panel_running
    status_line = render_campaign_status_line(state)
    assert "task_1" in status_line
    assert "web" in status_line

    # Worker live step updates dual budget
    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.WORKER_STEP,
            campaign_id="camp_1",
            task_id="task_1",
            phase="web",
            tool_profile="web",
            attempts=1,
            max_attempts=3,
            task_steps=4,
            task_max_steps=15,
            task_cost_usd=0.45,
            task_max_cost_usd=2.0,
            campaign_steps=5,
            campaign_max_steps=100,
            campaign_cost_usd=0.55,
            campaign_max_cost_usd=10.0,
            message="Step 4 completed",
        )
    )
    panel_step = render_campaign_panel(state).plain
    assert "4/15" in panel_step
    assert "0.45" in panel_step
    assert "2.00" in panel_step
    assert "5/100" in panel_step
    assert "0.55" in panel_step

    # Stuck event redacts secrets and updates queue counters
    secret = "sk-proj-tuileak1234567890"
    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.TASK_STUCK,
            campaign_id="camp_1",
            task_id="task_1",
            queue_counts={"pending": 1, "completed": 0, "stuck": 1, "exhausted": 0},
            message=f"Loop aborted OPENAI_API_KEY={secret}",
        )
    )
    panel_stuck = render_campaign_panel(state).plain
    assert "stuck" in panel_stuck.lower()
    assert secret not in panel_stuck
    assert state.queue.stuck == 1

    # Budget exceeded alert
    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.BUDGET_EXCEEDED,
            campaign_id="camp_1",
            campaign_status="budget_exceeded",
            campaign_steps=100,
            campaign_max_steps=100,
            campaign_cost_usd=10.0,
            campaign_max_cost_usd=10.0,
            queue_counts={"pending": 0, "completed": 0, "stuck": 1, "exhausted": 1},
            message="Global cost limit reached",
        )
    )
    panel_budget = render_campaign_panel(state).plain
    assert "budget_exceeded" in panel_budget.lower()
    assert state.queue.exhausted == 1

    # Completed clears active task
    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.CAMPAIGN_COMPLETED,
            campaign_id="camp_1",
            campaign_status="completed",
            queue_counts={"pending": 0, "completed": 2, "stuck": 0, "exhausted": 0},
            campaign_steps=12,
            campaign_max_steps=100,
            campaign_cost_usd=1.40,
            campaign_max_cost_usd=10.0,
            message="Campaign completed",
        )
    )
    snap = state.snapshot()
    assert snap["campaign_status"] == "completed"
    assert snap["active_task"] is None
    assert snap["queue"]["completed"] == 2
    assert "completed" in render_campaign_status_line(state).lower()


@pytest.mark.asyncio
async def test_runner_live_events_and_hydrate_from_db(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    tmp_path: Path,
) -> None:
    events: list[CampaignEvent] = []
    live_state = CampaignUIState()

    def _on_event(ev: CampaignEvent) -> None:
        events.append(ev)
        live_state.apply_event(ev)

    llm = ScriptedLLMProvider(
        strategist_script=[
            _resp(
                json.dumps(
                    {
                        "action": "dispatch",
                        "rationale": "Dispatch recon",
                        "new_tasks": [
                            _task_spec_json(
                                host="10.10.10.60",
                                phase="recon",
                                profile="recon",
                                objective="Scan ports",
                            )
                        ],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            ),
            _resp(
                json.dumps(
                    {
                        "action": "finish",
                        "rationale": "Done",
                        "new_tasks": [],
                        "cancel_task_ids": [],
                        "reprioritize": {},
                    }
                )
            ),
        ],
        worker_script=[_resp(_worker_done_json("Found TCP 22"))],
    )
    store = ArtifactStore(orch_db, tmp_path / "artifacts")
    runner = CampaignRunner(
        db=orch_db,
        strategist=Strategist(db=orch_db, llm=llm, state_machine=state_machine),
        worker_factory=build_profiled_worker_factory(
            db=orch_db,
            state_machine=state_machine,
            llm=llm,
            runtime=_FakeRuntime(),
            available_tools=[],
            artifact_store=store,
            config=WorkerConfig(enforce_tool_profile=True),
            on_event=_on_event,
        ),
        state_machine=state_machine,
        snapshot_builder=SnapshotBuilder(orch_db),
        on_event=_on_event,
    )

    result = await runner.start_campaign(
        CampaignSpec(
            name="UI Event Test",
            objective="Verify live events",
            target_scope=["10.10.10.60"],
            max_cost_usd=10.0,
            max_steps=50,
        )
    )
    event_types = [e.event_type for e in events]
    assert CampaignEventType.CAMPAIGN_STARTED in event_types
    assert CampaignEventType.PLANNER_CYCLE in event_types
    assert CampaignEventType.TASK_DISPATCHED in event_types
    assert CampaignEventType.WORKER_STEP in event_types
    assert CampaignEventType.CAMPAIGN_COMPLETED in event_types
    assert live_state.campaign_status == "completed"
    assert live_state.queue.completed == 1

    # Cold hydrate from SQLite produces matching state
    hydrated = CampaignUIState()
    hydrated.hydrate_from_db(orch_db, result.campaign.id)
    assert hydrated.campaign_id == result.campaign.id
    assert hydrated.campaign_status == "completed"
    assert hydrated.queue.completed == 1
    assert hydrated.budget.campaign_steps == result.campaign.steps_used


def test_tui_adapter_handles_events_headless_and_keeps_legacy_commands() -> None:
    sigs = {sig for sig, _desc in COMMAND_SIGNATURES}
    assert "/campaign run <objective>" in sigs
    assert "/campaign resume <campaign_id>" in sigs
    assert "/campaign status [campaign_id]" in sigs
    # Legacy commands intact
    assert "/agent <task>" in sigs
    assert "/crew <task>" in sigs
    assert "/assist <task>" in sigs

    app = PentestAgentTUI(target="10.10.10.70", model="gpt-4o-mini", use_docker=True)
    app.on_campaign_event(
        CampaignEvent(
            event_type=CampaignEventType.TASK_DISPATCHED,
            campaign_id="camp_tui",
            campaign_status="running",
            task_id="t_9",
            phase="ad",
            tool_profile="ad",
            attempts=2,
            max_attempts=3,
            task_steps=1,
            task_max_steps=20,
            task_cost_usd=0.2,
            task_max_cost_usd=3.0,
            campaign_steps=5,
            campaign_max_steps=80,
            campaign_cost_usd=0.9,
            campaign_max_cost_usd=15.0,
            queue_counts={"pending": 2, "running": 1, "completed": 1, "stuck": 0, "exhausted": 0},
            message="Active AD check",
        )
    )
    assert app._campaign_ui_state.campaign_id == "camp_tui"
    assert app._campaign_ui_state.active_task is not None
    assert app._campaign_ui_state.active_task.tool_profile == "ad"


def test_tui_state_edge_cases_and_hydrate_errors(
    orch_db: OrchestratorDB, state_machine: TaskStateMachine
) -> None:
    from orchestrator import CampaignNotFoundError, TaskPhase, TaskStatus
    from tests.orchestrator.conftest import make_task_spec

    state = CampaignUIState()
    # Zero budget renders cleanly without division by zero
    assert "0%" in render_campaign_panel(state).plain

    # Paused / failed / exhausted event branches + long message clipping
    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.CAMPAIGN_PAUSED,
            campaign_id="camp_e",
            message="p" * 250,
        )
    )
    assert state.campaign_status == "paused"
    assert state.last_message.endswith("...")

    state.apply_event(
        CampaignEvent(
            event_type=CampaignEventType.CAMPAIGN_FAILED,
            campaign_id="camp_e",
            message="fatal",
        )
    )
    assert state.campaign_status == "failed"

    # Hydrate missing campaign raises fail-closed
    with pytest.raises(CampaignNotFoundError):
        state.hydrate_from_db(orch_db, "camp_missing")

    # Hydrate campaign with an active RUNNING task and zero events
    camp = orch_db.create_campaign(
        CampaignSpec(
            name="Running Hydrate",
            objective="Test running hydrate",
            target_scope=["10.10.10.80"],
            max_cost_usd=5.0,
            max_steps=30,
        )
    )
    t1 = state_machine.create_task(
        camp.id,
        make_task_spec(host="10.10.10.80", phase=TaskPhase.AD, tool_profile="ad"),
    )
    state_machine.transition_task(t1.id, TaskStatus.RUNNING, reason="running")
    hydrated = CampaignUIState()
    hydrated.hydrate_from_db(orch_db, camp.id)
    assert hydrated.active_task is not None
    assert hydrated.active_task.task_id == t1.id
    assert hydrated.active_task.tool_profile == "ad"
    assert hydrated.queue.running == 1

