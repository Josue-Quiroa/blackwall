"""Strict Pydantic v2 contract tests for orchestrator.contracts."""

from __future__ import annotations

import math
from typing import Any

import pytest
from pydantic import ValidationError

from orchestrator.contracts import (
    ArtifactRecord,
    CampaignRecord,
    CampaignSpec,
    CampaignStatus,
    FailedAttemptRecord,
    StrategistAction,
    StrategistDecision,
    TaskCreateSpec,
    TaskEventRecord,
    TaskPhase,
    TaskRecord,
    TaskStatus,
    WorkerResult,
    WorkerStatus,
)

VALID_SHA256 = "a" * 64
VALID_CMD_HASH = "0123456789abcdef" * 4


def _base_task_kwargs(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "host": "10.10.10.5",
        "phase": "recon",
        "tool_profile": "recon_safe",
        "objective": "Identify exposed TCP services.",
        "acceptance_criteria": ["List open TCP ports"],
        "depends_on": [],
        "priority": 50,
        "max_steps": 15,
        "max_cost_usd": 1.25,
        "max_attempts": 3,
    }
    data.update(overrides)
    return data


def _base_artifact_kwargs(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": "art-1",
        "campaign_id": "camp-1",
        "task_id": "task-1",
        "step_number": 1,
        "tool_name": "nmap",
        "command_hash": VALID_CMD_HASH,
        "exit_code": 0,
        "file_path": "loot/artifacts/art-1.txt",
        "byte_size": 1024,
        "line_count": 42,
        "sha256": VALID_SHA256,
    }
    data.update(overrides)
    return data


def _base_worker_result_kwargs(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "status": "completed",
        "summary": "Discovered SSH on 22/tcp and HTTP on 80/tcp.",
        "new_facts_count": 2,
        "failed_attempts": [],
        "suggested_next_vectors": ["Enumerate HTTP endpoints"],
        "steps_used": 4,
        "cost_used_usd": 0.12,
    }
    data.update(overrides)
    return data


class TestEnums:
    def test_enum_members_match_contract(self) -> None:
        assert {m.value for m in CampaignStatus} == {
            "running",
            "paused",
            "completed",
            "budget_exceeded",
            "failed",
        }
        assert {m.value for m in TaskPhase} == {
            "recon",
            "enum",
            "web",
            "ad",
            "exploit",
            "privesc",
            "lateral",
            "verify",
        }
        assert {m.value for m in TaskStatus} == {
            "pending",
            "running",
            "completed",
            "failed",
            "stuck",
            "exhausted",
            "interrupted",
            "cancelled",
        }
        assert {m.value for m in StrategistAction} == {"dispatch", "finish", "abort"}
        assert {m.value for m in WorkerStatus} == {
            "completed",
            "failed",
            "stuck",
            "interrupted",
        }

    @pytest.mark.parametrize("bad_phase", ["RECON", " recon", "recon ", "scan", 1, True, None])
    def test_task_phase_rejects_invalid_and_non_exact_values(self, bad_phase: Any) -> None:
        with pytest.raises(ValidationError):
            TaskCreateSpec(**_base_task_kwargs(phase=bad_phase))

    @pytest.mark.parametrize(
        "bad_status",
        ["pending", "running", "exhausted", "cancelled", "COMPLETED", 0, True, None],
    )
    def test_worker_result_rejects_non_worker_status(self, bad_status: Any) -> None:
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(status=bad_status))


class TestCampaignModels:
    def test_campaign_spec_valid_and_frozen(self) -> None:
        spec = CampaignSpec(
            name="Internal AD",
            objective="Assess domain posture.",
            target_scope=["10.0.0.0/24", "dc01.local"],
            max_cost_usd=10.0,
            max_steps=50,
            metadata={"owner": "qa"},
        )
        assert spec.max_cost_usd == 10.0
        with pytest.raises(ValidationError):
            spec.name = "Mutated"  # type: ignore[misc]

    @pytest.mark.parametrize(
        "field,value",
        [
            ("name", ""),
            ("name", "   "),
            ("objective", ""),
            ("objective", "   "),
            ("target_scope", []),
            ("target_scope", [""]),
            ("target_scope", ["   "]),
            ("target_scope", ["10.0.0.1", "10.0.0.1"]),
            ("target_scope", "10.0.0.1"),
            ("max_cost_usd", 0.0),
            ("max_cost_usd", -5.0),
            ("max_cost_usd", math.nan),
            ("max_cost_usd", math.inf),
            ("max_cost_usd", -math.inf),
            ("max_cost_usd", True),
            ("max_cost_usd", "10.0"),
            ("max_steps", 0),
            ("max_steps", -1),
            ("max_steps", 10001),
            ("max_steps", True),
            ("max_steps", "50"),
            ("max_steps", 50.0),
        ],
    )
    def test_campaign_spec_rejects_invalid_fields(self, field: str, value: Any) -> None:
        payload: dict[str, Any] = {
            "name": "Camp",
            "objective": "Obj",
            "target_scope": ["10.0.0.1"],
            "max_cost_usd": 5.0,
            "max_steps": 100,
        }
        payload[field] = value
        with pytest.raises(ValidationError):
            CampaignSpec(**payload)

    def test_campaign_spec_rejects_extra_fields(self) -> None:
        with pytest.raises(ValidationError):
            CampaignSpec(
                name="Camp",
                objective="Obj",
                target_scope=["10.0.0.1"],
                max_cost_usd=5.0,
                extra_field="boom",  # type: ignore[call-arg]
            )

    def test_campaign_record_roundtrip_and_negative_usage_rejected(self) -> None:
        rec = CampaignRecord(
            id="camp-1",
            name="Camp",
            objective="Obj",
            target_scope=["10.0.0.1"],
            status=CampaignStatus.RUNNING,
            max_cost_usd=5.0,
            cost_used_usd=0.25,
            max_steps=50,
            steps_used=3,
            metadata={},
            created_at="2026-12-30T00:00:00+00:00",
            updated_at="2026-12-30T00:00:00+00:00",
        )
        restored = CampaignRecord.model_validate_json(rec.model_dump_json())
        assert restored == rec

        with pytest.raises(ValidationError):
            CampaignRecord(**{**rec.model_dump(), "cost_used_usd": -0.01})
        with pytest.raises(ValidationError):
            CampaignRecord(**{**rec.model_dump(), "steps_used": -1})


class TestTaskModels:
    def test_task_create_spec_valid_boundaries(self) -> None:
        low = TaskCreateSpec(
            **_base_task_kwargs(priority=1, max_steps=5, max_cost_usd=0.0001, max_attempts=1)
        )
        high = TaskCreateSpec(
            **_base_task_kwargs(priority=100, max_steps=60, max_cost_usd=500.0, max_attempts=10)
        )
        assert low.priority == 1
        assert high.priority == 100
        assert low.max_steps == 5
        assert high.max_steps == 60

    @pytest.mark.parametrize(
        "field,value",
        [
            ("priority", 0),
            ("priority", 101),
            ("priority", "50"),
            ("priority", True),
            ("priority", 50.0),
            ("max_steps", 4),
            ("max_steps", 61),
            ("max_steps", "15"),
            ("max_steps", True),
            ("max_cost_usd", -1.0),
            ("max_cost_usd", 0.0),
            ("max_cost_usd", math.nan),
            ("max_cost_usd", math.inf),
            ("max_cost_usd", True),
            ("max_cost_usd", "1.0"),
            ("max_attempts", 0),
            ("max_attempts", 11),
            ("max_attempts", True),
            ("host", ""),
            ("host", "   "),
            ("host", 123),
            ("tool_profile", ""),
            ("objective", ""),
            ("acceptance_criteria", []),
            ("acceptance_criteria", [""]),
            ("acceptance_criteria", ["   "]),
            ("acceptance_criteria", "Single string instead of list"),
            ("acceptance_criteria", ["ok", "ok"]),
            ("acceptance_criteria", ["a" * 301]),
            ("depends_on", [""]),
            ("depends_on", ["   "]),
            ("depends_on", ["t1", "t1"]),
            ("depends_on", ("t1",)),
        ],
    )
    def test_task_create_spec_rejects_invalid_values(self, field: str, value: Any) -> None:
        with pytest.raises(ValidationError):
            TaskCreateSpec(**_base_task_kwargs(**{field: value}))

    def test_task_create_spec_rejects_extra_field_and_is_frozen(self) -> None:
        with pytest.raises(ValidationError):
            TaskCreateSpec(**_base_task_kwargs(unknown_key="nope"))

        spec = TaskCreateSpec(**_base_task_kwargs())
        with pytest.raises(ValidationError):
            spec.priority = 99  # type: ignore[misc]

    def test_task_record_json_roundtrip(self) -> None:
        rec = TaskRecord(
            id="task-1",
            campaign_id="camp-1",
            host="10.10.10.5",
            phase=TaskPhase.WEB,
            tool_profile="web_default",
            objective="Check HTTP headers.",
            acceptance_criteria=["Headers recorded"],
            depends_on=["task-0"],
            priority=80,
            status=TaskStatus.PENDING,
            attempts=0,
            max_attempts=3,
            max_steps=20,
            steps_used=0,
            max_cost_usd=2.0,
            cost_used_usd=0.0,
            result_summary=None,
            last_error=None,
            created_at="2026-12-30T00:00:00+00:00",
            updated_at="2026-12-30T00:00:00+00:00",
        )
        assert TaskRecord.model_validate_json(rec.model_dump_json()) == rec

        with pytest.raises(ValidationError):
            TaskRecord(**{**rec.model_dump(), "result_summary": "x" * 801})


class TestStrategistDecision:
    def test_valid_dispatch_with_five_tasks(self) -> None:
        tasks = [TaskCreateSpec(**_base_task_kwargs(host=f"10.0.0.{i}")) for i in range(5)]
        decision = StrategistDecision(
            action=StrategistAction.DISPATCH,
            rationale="Dispatch initial recon wave.",
            new_tasks=tasks,
            cancel_task_ids=["old-1"],
            reprioritize={"existing-1": 90},
        )
        assert len(decision.new_tasks) == 5

    def test_rejects_six_new_tasks(self) -> None:
        tasks = [TaskCreateSpec(**_base_task_kwargs(host=f"10.0.0.{i}")) for i in range(6)]
        with pytest.raises(ValidationError):
            StrategistDecision(
                action=StrategistAction.DISPATCH,
                rationale="Too many tasks.",
                new_tasks=tasks,
            )

    @pytest.mark.parametrize("action", [StrategistAction.FINISH, StrategistAction.ABORT])
    def test_rejects_finish_or_abort_with_new_tasks(self, action: StrategistAction) -> None:
        with pytest.raises(ValidationError):
            StrategistDecision(
                action=action,
                rationale="Should fail.",
                new_tasks=[TaskCreateSpec(**_base_task_kwargs())],
            )

    def test_rejects_cancel_and_reprioritize_overlap_and_bad_prio(self) -> None:
        with pytest.raises(ValidationError):
            StrategistDecision(
                action=StrategistAction.DISPATCH,
                rationale="Conflicting ops.",
                cancel_task_ids=["task-1"],
                reprioritize={"task-1": 80},
            )
        for bad_prio in (0, 101, True, "50"):
            with pytest.raises(ValidationError):
                StrategistDecision(
                    action=StrategistAction.DISPATCH,
                    rationale="Bad prio.",
                    reprioritize={"task-1": bad_prio},  # type: ignore[dict-item]
                )

    def test_rejects_extra_field(self) -> None:
        with pytest.raises(ValidationError):
            StrategistDecision(
                action=StrategistAction.FINISH,
                rationale="Done.",
                injected="x",  # type: ignore[call-arg]
            )


class TestFailedAttemptArtifactAndWorkerResult:
    def test_failed_attempt_valid_and_rejects_bad_inputs(self) -> None:
        fa = FailedAttemptRecord(
            host="10.10.10.5",
            service="ssh",
            technique="password-spray",
            reason="account lockout policy triggered",
            evidence_artifact_id="art-1",
        )
        assert fa.evidence_artifact_id == "art-1"

        with pytest.raises(ValidationError):
            FailedAttemptRecord(
                host=" ",
                service="ssh",
                technique="spray",
                reason="fail",
            )
        with pytest.raises(ValidationError):
            FailedAttemptRecord(
                host="10.10.10.5",
                service="ssh",
                technique="spray",
                reason="fail",
                extra="no",  # type: ignore[call-arg]
            )

    def test_artifact_record_valid_and_sha256_strict(self) -> None:
        art = ArtifactRecord(**_base_artifact_kwargs())
        assert ArtifactRecord.model_validate_json(art.model_dump_json()) == art

        for bad_hash in ("A" * 64, "a" * 63, "a" * 65, "z" * 64, ""):
            with pytest.raises(ValidationError):
                ArtifactRecord(**_base_artifact_kwargs(sha256=bad_hash))
            with pytest.raises(ValidationError):
                ArtifactRecord(**_base_artifact_kwargs(command_hash=bad_hash))

        for bad_path in ("", "   ", "loot/bad\x00file.txt"):
            with pytest.raises(ValidationError):
                ArtifactRecord(**_base_artifact_kwargs(file_path=bad_path))

        for field in ("step_number", "byte_size", "line_count"):
            with pytest.raises(ValidationError):
                ArtifactRecord(**_base_artifact_kwargs(**{field: -1}))

        with pytest.raises(ValidationError):
            ArtifactRecord(**_base_artifact_kwargs(extra="bad"))

    def test_worker_result_boundaries_and_roundtrip(self) -> None:
        ok = WorkerResult(**_base_worker_result_kwargs(summary="x" * 800))
        restored = WorkerResult.model_validate_json(ok.model_dump_json())
        assert restored == ok

        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(summary="x" * 801))
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(summary="   "))
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(new_facts_count=-1))
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(steps_used=-1))
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(cost_used_usd=-0.01))
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(suggested_next_vectors=["v"] * 11))
        with pytest.raises(ValidationError):
            WorkerResult(**_base_worker_result_kwargs(extra="no"))

    def test_task_event_record_valid(self) -> None:
        ev = TaskEventRecord(
            id=1,
            campaign_id="camp-1",
            task_id="task-1",
            event_type="created",
            from_status=None,
            to_status=TaskStatus.PENDING,
            reason="initial",
            payload={"k": "v"},
            created_at="2026-12-30T00:00:00+00:00",
        )
        assert ev.to_status is TaskStatus.PENDING
