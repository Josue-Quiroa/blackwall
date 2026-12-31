"""Strict phase-based tool profiles and fail-closed allowlist filtering."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Optional

from pentestagent.llm.budget import BudgetCircuitBreaker
from pentestagent.store.sqlite_store import FactStore
from pentestagent.tools.registry import Tool

from .artifacts import ArtifactStore, create_artifact_tools
from .contracts import TaskPhase, TaskRecord
from .db import OrchestratorDB
from .state_machine import TaskStateMachine

if TYPE_CHECKING:
    from .tui_state import CampaignEvent
    from .worker import EphemeralWorker, WorkerConfig

logger = logging.getLogger(__name__)


class UnknownToolProfileError(ValueError):
    """Raised fail-closed when a requested tool profile is not in the canonical catalog."""


CORE_MEMORY_AND_ARTIFACT_TOOLS: frozenset[str] = frozenset(
    {
        "record_fact",
        "query_facts",
        "grep_artifact",
        "read_artifact_lines",
    }
)

AD_GUARDIAN_SERVER_NAMES: frozenset[str] = frozenset(
    {
        "ad-guardian",
        "ad_guardian",
    }
)

AD_GUARDIAN_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "adg_run_audit",
        "adg_list_findings",
        "adg_get_finding",
        "adg_suggest_remediation",
        "adg_attach_poc",
    }
)

AD_GUARDIAN_VERIFY_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "adg_list_findings",
        "adg_get_finding",
        "adg_attach_poc",
    }
)

ALWAYS_EXCLUDED_TOOLS: frozenset[str] = frozenset(
    {
        "finish",
        "notes",
        "spawn_mcp_agent",
        "despawn_mcp_agent",
    }
)


@dataclass(frozen=True)
class ToolProfileSpec:
    """Declarative allowlist for a single orchestration phase profile."""

    name: str
    description: str
    local_tools: frozenset[str]
    mcp_tools: frozenset[str] = frozenset()
    core_tools: frozenset[str] = CORE_MEMORY_AND_ARTIFACT_TOOLS

    @property
    def allowed_local_names(self) -> frozenset[str]:
        """Return the union of mandatory core tools and profile-specific local tools."""
        return self.core_tools | self.local_tools


@dataclass(frozen=True)
class ResolvedToolProfile:
    """Concrete filtered tool set resolved against currently connected tools."""

    profile: ToolProfileSpec
    tools: tuple[Tool, ...]
    resolved_tool_names: tuple[str, ...]
    missing_optional_mcp_tools: tuple[str, ...]
    excluded_tool_names: tuple[str, ...]


TOOL_PROFILES: Mapping[str, ToolProfileSpec] = {
    TaskPhase.RECON.value: ToolProfileSpec(
        name=TaskPhase.RECON.value,
        description="Network/host discovery and service fingerprinting via CLI.",
        local_tools=frozenset({"terminal"}),
    ),
    TaskPhase.ENUM.value: ToolProfileSpec(
        name=TaskPhase.ENUM.value,
        description="Targeted service, banner, and share enumeration via CLI.",
        local_tools=frozenset({"terminal"}),
    ),
    TaskPhase.WEB.value: ToolProfileSpec(
        name=TaskPhase.WEB.value,
        description="Web application assessment with CLI, browser, and CVE research.",
        local_tools=frozenset({"terminal", "browser", "web_search"}),
    ),
    TaskPhase.AD.value: ToolProfileSpec(
        name=TaskPhase.AD.value,
        description="Active Directory posture audit with CLI and optional ad-guardian MCP.",
        local_tools=frozenset({"terminal"}),
        mcp_tools=AD_GUARDIAN_MCP_TOOLS,
    ),
    TaskPhase.EXPLOIT.value: ToolProfileSpec(
        name=TaskPhase.EXPLOIT.value,
        description="Controlled exploit validation with CLI, browser, and CVE research.",
        local_tools=frozenset({"terminal", "browser", "web_search"}),
    ),
    TaskPhase.PRIVESC.value: ToolProfileSpec(
        name=TaskPhase.PRIVESC.value,
        description="Local privilege escalation checks with CLI and CVE research.",
        local_tools=frozenset({"terminal", "web_search"}),
    ),
    TaskPhase.LATERAL.value: ToolProfileSpec(
        name=TaskPhase.LATERAL.value,
        description="Scoped lateral movement checks via CLI.",
        local_tools=frozenset({"terminal"}),
    ),
    TaskPhase.VERIFY.value: ToolProfileSpec(
        name=TaskPhase.VERIFY.value,
        description="Finding verification and evidence attachment (CLI, browser, read-only AD MCP).",
        local_tools=frozenset({"terminal", "browser"}),
        mcp_tools=AD_GUARDIAN_VERIFY_MCP_TOOLS,
    ),
}


def list_tool_profiles() -> tuple[str, ...]:
    """Return canonical tool profile names in deterministic order."""
    return tuple(TOOL_PROFILES.keys())


def get_profile_spec(profile_name: str) -> ToolProfileSpec:
    """Return the ``ToolProfileSpec`` for ``profile_name`` or raise fail-closed."""
    if not isinstance(profile_name, str):
        raise UnknownToolProfileError(
            f"Unknown tool profile {profile_name!r}; expected one of: "
            f"{', '.join(list_tool_profiles())}"
        )
    spec = TOOL_PROFILES.get(profile_name)
    if spec is None:
        raise UnknownToolProfileError(
            f"Unknown tool profile {profile_name!r}; expected one of: "
            f"{', '.join(list_tool_profiles())}"
        )
    return spec


def _match_allowed_mcp_tool(
    tool: Tool, allowed_mcp_tools: frozenset[str]
) -> Optional[str]:
    """Match an external MCP tool strictly against allowed AD Guardian server + tool names."""
    if not allowed_mcp_tools:
        return None
    meta = tool.metadata if isinstance(tool.metadata, dict) else {}
    if meta.get("is_rag_optimizer"):
        return None

    if "mcp_server" in meta:
        server_name = meta.get("mcp_server")
        mcp_tool_name = meta.get("mcp_tool")
        if (
            isinstance(server_name, str)
            and server_name in AD_GUARDIAN_SERVER_NAMES
            and isinstance(mcp_tool_name, str)
            and mcp_tool_name in allowed_mcp_tools
        ):
            return mcp_tool_name
        return None

    for server_name in AD_GUARDIAN_SERVER_NAMES:
        prefix = f"mcp_{server_name}_"
        if tool.name.startswith(prefix):
            candidate = tool.name[len(prefix) :]
            if candidate in allowed_mcp_tools:
                return candidate
    return None


def resolve_profile_tools(
    profile_name: str,
    available_tools: Sequence[Tool],
    *,
    artifact_tools: Sequence[Tool] = (),
) -> ResolvedToolProfile:
    """Filter ``available_tools`` + ``artifact_tools`` strictly by ``profile_name``.

    Raises ``UnknownToolProfileError`` fail-closed if ``profile_name`` is unknown.
    If optional MCP tools for the profile are not currently connected, degrades
    gracefully by returning the available local/core tools and recording missing
    optional MCP tool names.
    """
    spec = get_profile_spec(profile_name)
    allowed_local = spec.allowed_local_names
    selected: dict[str, Tool] = {}
    matched_mcp_names: set[str] = set()
    excluded: list[str] = []

    for tool in (*available_tools, *artifact_tools):
        if not tool.enabled:
            excluded.append(tool.name)
            continue
        meta = tool.metadata if isinstance(tool.metadata, dict) else {}
        if meta.get("is_rag_optimizer"):
            excluded.append(tool.name)
            continue
        if tool.name in ALWAYS_EXCLUDED_TOOLS:
            excluded.append(tool.name)
            continue

        if tool.name in allowed_local:
            if tool.name not in selected:
                selected[tool.name] = tool
            continue

        matched_mcp = _match_allowed_mcp_tool(tool, spec.mcp_tools)
        if matched_mcp is not None:
            matched_mcp_names.add(matched_mcp)
            if tool.name not in selected:
                selected[tool.name] = tool
            continue

        excluded.append(tool.name)

    missing_mcp = tuple(sorted(spec.mcp_tools - matched_mcp_names))
    if missing_mcp:
        logger.warning(
            "Profile %r: optional MCP server 'ad-guardian' tools unavailable (%s); "
            "degrading cleanly to available tools.",
            spec.name,
            ", ".join(missing_mcp),
        )

    ordered_tools = tuple(selected.values())
    return ResolvedToolProfile(
        profile=spec,
        tools=ordered_tools,
        resolved_tool_names=tuple(t.name for t in ordered_tools),
        missing_optional_mcp_tools=missing_mcp,
        excluded_tool_names=tuple(sorted(set(excluded))),
    )


def build_profiled_worker_factory(
    *,
    db: OrchestratorDB,
    state_machine: TaskStateMachine,
    llm: Any,
    runtime: Any,
    available_tools: Sequence[Tool],
    artifact_store: ArtifactStore,
    budget_breaker: Optional[BudgetCircuitBreaker] = None,
    fact_store: Optional[FactStore] = None,
    scope: Optional[Sequence[str]] = None,
    config: Optional[WorkerConfig] = None,
    on_event: Optional[Callable[[CampaignEvent], None]] = None,
) -> Callable[[TaskRecord], EphemeralWorker]:
    """Create a ``CampaignRunner`` ``worker_factory`` that enforces tool profiles fail-closed."""
    from .worker import EphemeralWorker, WorkerConfig

    base_config = config if config is not None else WorkerConfig()
    enforced_config = replace(base_config, enforce_tool_profile=True)
    catalog_snapshot = list(available_tools)

    def _factory(task: TaskRecord) -> EphemeralWorker:
        artifact_tools = create_artifact_tools(
            artifact_store, campaign_id=task.campaign_id
        )
        resolved = resolve_profile_tools(
            task.tool_profile,
            catalog_snapshot,
            artifact_tools=artifact_tools,
        )
        return EphemeralWorker(
            db=db,
            state_machine=state_machine,
            llm=llm,
            runtime=runtime,
            tools=resolved.tools,
            artifact_store=artifact_store,
            budget_breaker=budget_breaker,
            fact_store=fact_store,
            scope=scope,
            config=enforced_config,
            on_event=on_event,
        )

    return _factory


__all__ = [
    "AD_GUARDIAN_MCP_TOOLS",
    "AD_GUARDIAN_SERVER_NAMES",
    "AD_GUARDIAN_VERIFY_MCP_TOOLS",
    "ALWAYS_EXCLUDED_TOOLS",
    "CORE_MEMORY_AND_ARTIFACT_TOOLS",
    "ResolvedToolProfile",
    "TOOL_PROFILES",
    "ToolProfileSpec",
    "UnknownToolProfileError",
    "build_profiled_worker_factory",
    "get_profile_spec",
    "list_tool_profiles",
    "resolve_profile_tools",
]
