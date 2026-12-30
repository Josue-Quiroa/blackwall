"""Shared fixtures for orchestrator Phase 1 tests."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from orchestrator.contracts import (
    CampaignRecord,
    CampaignSpec,
    TaskCreateSpec,
    TaskPhase,
)
from orchestrator.db import OrchestratorDB
from orchestrator.state_machine import TaskStateMachine


@pytest.fixture
def orch_db(tmp_path: Path) -> Iterator[OrchestratorDB]:
    """Yield an initialized OrchestratorDB and close it cleanly on teardown."""
    db = OrchestratorDB(tmp_path / "orchestrator.db")
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def state_machine(orch_db: OrchestratorDB) -> TaskStateMachine:
    """Return a TaskStateMachine bound to the ephemeral test database."""
    return TaskStateMachine(orch_db)


@pytest.fixture
def sample_campaign_spec() -> CampaignSpec:
    """Return a valid CampaignSpec for tests."""
    return CampaignSpec(
        name="Lab Assessment",
        objective="Enumerate and verify exposure across internal lab hosts.",
        target_scope=["10.10.10.0/24", "dc01.corp.local"],
        max_cost_usd=25.0,
        max_steps=200,
        metadata={"env": "lab"},
    )


@pytest.fixture
def created_campaign(
    orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
) -> CampaignRecord:
    """Persist and return a campaign ready for task creation."""
    return orch_db.create_campaign(sample_campaign_spec)


def make_task_spec(
    *,
    host: str = "10.10.10.10",
    phase: TaskPhase = TaskPhase.RECON,
    tool_profile: str = "recon_default",
    objective: str = "Scan TCP ports and fingerprint exposed services.",
    acceptance_criteria: list[str] | None = None,
    depends_on: list[str] | None = None,
    priority: int = 50,
    max_steps: int = 15,
    max_cost_usd: float = 1.0,
    max_attempts: int = 3,
) -> TaskCreateSpec:
    """Factory helper for valid TaskCreateSpec instances."""
    return TaskCreateSpec(
        host=host,
        phase=phase,
        tool_profile=tool_profile,
        objective=objective,
        acceptance_criteria=(
            ["Identify open ports and banners"]
            if acceptance_criteria is None
            else acceptance_criteria
        ),
        depends_on=[] if depends_on is None else depends_on,
        priority=priority,
        max_steps=max_steps,
        max_cost_usd=max_cost_usd,
        max_attempts=max_attempts,
    )
