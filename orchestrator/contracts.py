"""Strict Pydantic v2 data contracts for the Blackwall orchestrator."""

from __future__ import annotations

import re
from collections.abc import Callable
from enum import Enum
from typing import Annotated, Any, Optional, TypeVar

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

_EnumT = TypeVar("_EnumT", bound=Enum)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class CampaignStatus(str, Enum):
    """Lifecycle status of an orchestration campaign."""

    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    BUDGET_EXCEEDED = "budget_exceeded"
    FAILED = "failed"


class TaskPhase(str, Enum):
    """Execution phase taxonomy for orchestrated tasks."""

    RECON = "recon"
    ENUM = "enum"
    WEB = "web"
    AD = "ad"
    EXPLOIT = "exploit"
    PRIVESC = "privesc"
    LATERAL = "lateral"
    VERIFY = "verify"


class TaskStatus(str, Enum):
    """State-machine status for a single orchestrated task."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    STUCK = "stuck"
    EXHAUSTED = "exhausted"
    INTERRUPTED = "interrupted"
    CANCELLED = "cancelled"


class StrategistAction(str, Enum):
    """High-level control action emitted by the Strategist."""

    DISPATCH = "dispatch"
    FINISH = "finish"
    ABORT = "abort"


class WorkerStatus(str, Enum):
    """Allowed terminal/handoff statuses reportable by an ephemeral worker."""

    COMPLETED = "completed"
    FAILED = "failed"
    STUCK = "stuck"
    INTERRUPTED = "interrupted"


def _make_enum_validator(enum_cls: type[_EnumT]) -> Callable[[Any], _EnumT]:
    """Build a strict validator accepting only the enum instance or its exact string value."""
    members_by_value: dict[str, _EnumT] = {str(m.value): m for m in enum_cls}

    def _validate(value: Any) -> _EnumT:
        if isinstance(value, enum_cls):
            return value
        if type(value) is str and value in members_by_value:
            return members_by_value[value]
        allowed = ", ".join(sorted(members_by_value))
        raise ValueError(
            f"Invalid {enum_cls.__name__} value {value!r}; expected one of: {allowed}"
        )

    return _validate


StrictCampaignStatus = Annotated[
    CampaignStatus, BeforeValidator(_make_enum_validator(CampaignStatus))
]
StrictTaskPhase = Annotated[
    TaskPhase, BeforeValidator(_make_enum_validator(TaskPhase))
]
StrictTaskStatus = Annotated[
    TaskStatus, BeforeValidator(_make_enum_validator(TaskStatus))
]
StrictStrategistAction = Annotated[
    StrategistAction, BeforeValidator(_make_enum_validator(StrategistAction))
]
StrictWorkerStatus = Annotated[
    WorkerStatus, BeforeValidator(_make_enum_validator(WorkerStatus))
]


def _require_non_blank(value: str, field_name: str) -> str:
    if not value.strip():
        raise ValueError(f"{field_name} must not be empty or whitespace-only")
    return value


def _validate_unique_non_blank_list(values: list[str], field_name: str) -> list[str]:
    seen: set[str] = set()
    for item in values:
        if not item.strip():
            raise ValueError(f"{field_name} items must not be empty or whitespace-only")
        if item in seen:
            raise ValueError(f"{field_name} contains duplicate entry: {item!r}")
        seen.add(item)
    return values


class OrchestratorModel(BaseModel):
    """Fail-closed immutable base model prohibiting extra fields and coercion."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        frozen=True,
        allow_inf_nan=False,
    )


class CampaignSpec(OrchestratorModel):
    """Input specification for creating a new orchestration campaign."""

    name: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=4000)
    target_scope: list[str] = Field(min_length=1)
    max_cost_usd: float = Field(gt=0.0)
    max_steps: int = Field(default=100, ge=1, le=10000)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", "objective")
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("target_scope")
    @classmethod
    def _check_scope(cls, value: list[str]) -> list[str]:
        return _validate_unique_non_blank_list(value, "target_scope")


class CampaignRecord(OrchestratorModel):
    """Persisted campaign record returned from the orchestrator store."""

    id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    objective: str = Field(min_length=1, max_length=4000)
    target_scope: list[str] = Field(min_length=1)
    status: StrictCampaignStatus
    max_cost_usd: float = Field(gt=0.0)
    cost_used_usd: float = Field(ge=0.0)
    max_steps: int = Field(ge=1, le=10000)
    steps_used: int = Field(ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(min_length=1)
    updated_at: str = Field(min_length=1)
    completed_at: Optional[str] = None

    @field_validator("id", "name", "objective", "created_at", "updated_at")
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("target_scope")
    @classmethod
    def _check_scope(cls, value: list[str]) -> list[str]:
        return _validate_unique_non_blank_list(value, "target_scope")


class TaskCreateSpec(OrchestratorModel):
    """Input specification for enqueueing a new task into the campaign DAG."""

    host: str = Field(min_length=1, max_length=255)
    phase: StrictTaskPhase
    tool_profile: str = Field(min_length=1, max_length=100)
    objective: str = Field(min_length=1, max_length=2000)
    acceptance_criteria: list[str] = Field(min_length=1)
    depends_on: list[str] = Field(default_factory=list)
    priority: int = Field(default=50, ge=1, le=100)
    max_steps: int = Field(default=15, ge=5, le=60)
    max_cost_usd: float = Field(gt=0.0)
    max_attempts: int = Field(default=3, ge=1, le=10)

    @field_validator("host", "tool_profile", "objective")
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("acceptance_criteria")
    @classmethod
    def _check_acceptance_criteria(cls, value: list[str]) -> list[str]:
        _validate_unique_non_blank_list(value, "acceptance_criteria")
        for item in value:
            if len(item) > 300:
                raise ValueError("acceptance_criteria items must be <= 300 characters")
        return value

    @field_validator("depends_on")
    @classmethod
    def _check_depends_on(cls, value: list[str]) -> list[str]:
        return _validate_unique_non_blank_list(value, "depends_on")


class TaskRecord(OrchestratorModel):
    """Persisted task node in a campaign DAG."""

    id: str = Field(min_length=1, max_length=128)
    campaign_id: str = Field(min_length=1, max_length=128)
    host: str = Field(min_length=1, max_length=255)
    phase: StrictTaskPhase
    tool_profile: str = Field(min_length=1, max_length=100)
    objective: str = Field(min_length=1, max_length=2000)
    acceptance_criteria: list[str] = Field(min_length=1)
    depends_on: list[str] = Field(default_factory=list)
    priority: int = Field(ge=1, le=100)
    status: StrictTaskStatus
    attempts: int = Field(ge=0)
    max_attempts: int = Field(ge=1, le=10)
    max_steps: int = Field(ge=5, le=60)
    steps_used: int = Field(ge=0)
    max_cost_usd: float = Field(gt=0.0)
    cost_used_usd: float = Field(ge=0.0)
    result_summary: Optional[str] = Field(default=None, max_length=800)
    last_error: Optional[str] = None
    created_at: str = Field(min_length=1)
    updated_at: str = Field(min_length=1)
    started_at: Optional[str] = None
    completed_at: Optional[str] = None

    @field_validator(
        "id",
        "campaign_id",
        "host",
        "tool_profile",
        "objective",
        "created_at",
        "updated_at",
    )
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("acceptance_criteria")
    @classmethod
    def _check_acceptance_criteria(cls, value: list[str]) -> list[str]:
        return _validate_unique_non_blank_list(value, "acceptance_criteria")

    @field_validator("depends_on")
    @classmethod
    def _check_depends_on(cls, value: list[str]) -> list[str]:
        return _validate_unique_non_blank_list(value, "depends_on")


class StrategistDecision(OrchestratorModel):
    """Validated control decision emitted by the Strategist planner."""

    action: StrictStrategistAction
    rationale: str = Field(min_length=1, max_length=2000)
    new_tasks: list[TaskCreateSpec] = Field(default_factory=list, max_length=5)
    cancel_task_ids: list[str] = Field(default_factory=list)
    reprioritize: dict[str, Annotated[int, Field(ge=1, le=100)]] = Field(
        default_factory=dict
    )

    @field_validator("rationale")
    @classmethod
    def _check_rationale(cls, value: str) -> str:
        return _require_non_blank(value, "rationale")

    @field_validator("cancel_task_ids")
    @classmethod
    def _check_cancel_ids(cls, value: list[str]) -> list[str]:
        return _validate_unique_non_blank_list(value, "cancel_task_ids")

    @field_validator("reprioritize")
    @classmethod
    def _check_reprioritize_keys(cls, value: dict[str, int]) -> dict[str, int]:
        for key in value:
            _require_non_blank(key, "reprioritize key")
        return value

    @model_validator(mode="after")
    def _check_action_consistency(self) -> StrategistDecision:
        if self.action in {StrategistAction.FINISH, StrategistAction.ABORT}:
            if self.new_tasks:
                raise ValueError(
                    f"action={self.action.value!r} cannot include new_tasks"
                )
        overlap = set(self.cancel_task_ids) & set(self.reprioritize.keys())
        if overlap:
            raise ValueError(
                f"Cannot both cancel and reprioritize the same task(s): {sorted(overlap)}"
            )
        return self


class FailedAttemptRecord(OrchestratorModel):
    """Negative-knowledge record preventing repeated dead-end techniques."""

    host: str = Field(min_length=1, max_length=255)
    service: str = Field(min_length=1, max_length=128)
    technique: str = Field(min_length=1, max_length=200)
    reason: str = Field(min_length=1, max_length=1000)
    evidence_artifact_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    campaign_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    task_id: Optional[str] = Field(default=None, min_length=1, max_length=128)
    created_at: Optional[str] = None

    @field_validator("host", "service", "technique", "reason")
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("evidence_artifact_id", "id", "campaign_id", "task_id")
    @classmethod
    def _check_optional_non_blank(cls, value: Optional[str], info: Any) -> Optional[str]:
        if value is None:
            return None
        return _require_non_blank(value, str(info.field_name))


class ArtifactRecord(OrchestratorModel):
    """Metadata record pointing to an offloaded tool output artifact on disk."""

    id: str = Field(min_length=1, max_length=128)
    campaign_id: str = Field(min_length=1, max_length=128)
    task_id: str = Field(min_length=1, max_length=128)
    step_number: int = Field(ge=0)
    tool_name: str = Field(min_length=1, max_length=100)
    command_hash: str
    exit_code: int
    file_path: str = Field(min_length=1, max_length=1024)
    byte_size: int = Field(ge=0)
    line_count: int = Field(ge=0)
    sha256: str
    created_at: Optional[str] = None

    @field_validator("id", "campaign_id", "task_id", "tool_name")
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("file_path")
    @classmethod
    def _check_file_path(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("file_path must not contain null bytes")
        return _require_non_blank(value, "file_path")

    @field_validator("command_hash", "sha256")
    @classmethod
    def _check_sha256(cls, value: str, info: Any) -> str:
        if not _SHA256_RE.match(value):
            raise ValueError(
                f"{info.field_name} must be a 64-character lowercase hex SHA-256 digest"
            )
        return value


class WorkerResult(OrchestratorModel):
    """Bounded summary returned by an ephemeral worker upon task completion."""

    status: StrictWorkerStatus
    summary: str = Field(min_length=1, max_length=800)
    new_facts_count: int = Field(ge=0)
    failed_attempts: list[FailedAttemptRecord] = Field(default_factory=list)
    suggested_next_vectors: list[str] = Field(default_factory=list, max_length=10)
    steps_used: int = Field(ge=0)
    cost_used_usd: float = Field(ge=0.0)

    @field_validator("summary")
    @classmethod
    def _check_summary(cls, value: str) -> str:
        return _require_non_blank(value, "summary")

    @field_validator("suggested_next_vectors")
    @classmethod
    def _check_vectors(cls, value: list[str]) -> list[str]:
        for item in value:
            _require_non_blank(item, "suggested_next_vectors item")
        return value


class TaskEventRecord(OrchestratorModel):
    """Immutable audit log entry capturing task lifecycle transitions."""

    id: Optional[int] = None
    campaign_id: str = Field(min_length=1, max_length=128)
    task_id: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=100)
    from_status: Optional[StrictTaskStatus] = None
    to_status: Optional[StrictTaskStatus] = None
    reason: Optional[str] = None
    payload: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(min_length=1)

    @field_validator("campaign_id", "task_id", "event_type", "created_at")
    @classmethod
    def _check_non_blank(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))


__all__ = [
    "ArtifactRecord",
    "CampaignRecord",
    "CampaignSpec",
    "CampaignStatus",
    "FailedAttemptRecord",
    "OrchestratorModel",
    "StrategistAction",
    "StrategistDecision",
    "TaskCreateSpec",
    "TaskEventRecord",
    "TaskPhase",
    "TaskRecord",
    "TaskStatus",
    "WorkerResult",
    "WorkerStatus",
]
