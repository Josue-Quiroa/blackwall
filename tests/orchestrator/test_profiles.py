"""TDD tests for orchestrator tool profiles and fail-closed worker filtering."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional

import pytest

from orchestrator import (
    AD_GUARDIAN_MCP_TOOLS,
    ALWAYS_EXCLUDED_TOOLS,
    CORE_MEMORY_AND_ARTIFACT_TOOLS,
    ArtifactStore,
    CampaignSpec,
    EphemeralWorker,
    OrchestratorDB,
    TaskPhase,
    TaskStateMachine,
    UnknownToolProfileError,
    WorkerConfig,
    build_profiled_worker_factory,
    get_profile_spec,
    list_tool_profiles,
    resolve_profile_tools,
)
from pentestagent.tools.registry import (
    Tool,
    ToolSchema,
    clear_tools,
    get_tool_names,
    register_tool_instance,
)
from tests.orchestrator.conftest import make_task_spec
from tests.orchestrator.test_e2e_mocked import ScriptedLLMProvider, _FakeRuntime, _resp


def _dummy_tool(
    name: str,
    *,
    category: str = "general",
    enabled: bool = True,
    metadata: Optional[dict[str, Any]] = None,
) -> Tool:
    async def _noop(arguments: dict[str, Any], runtime: Any) -> str:
        return json.dumps({"tool": name, "args": arguments, "ok": True})

    return Tool(
        name=name,
        description=f"Test tool {name}",
        schema=ToolSchema(type="object", properties={}, required=[]),
        execute_fn=_noop,
        category=category,
        enabled=enabled,
        metadata={} if metadata is None else dict(metadata),
    )


def _make_full_catalog(*, ad_server: str = "ad-guardian") -> list[Tool]:
    """Build a realistic catalog including local, artifact, TUI-only, AD MCP, and non-AD MCP tools."""
    tools = [
        _dummy_tool("terminal", category="execution"),
        _dummy_tool("browser", category="web"),
        _dummy_tool("web_search", category="research"),
        _dummy_tool("record_fact", category="utility"),
        _dummy_tool("query_facts", category="utility"),
        _dummy_tool("grep_artifact", category="artifact"),
        _dummy_tool("read_artifact_lines", category="artifact"),
        _dummy_tool("finish", category="workflow"),
        _dummy_tool("notes", category="utility"),
        _dummy_tool("spawn_mcp_agent", category="agents"),
        _dummy_tool("despawn_mcp_agent", category="agents"),
        _dummy_tool(
            f"mcp_{ad_server}_adg_run_audit",
            category=f"mcp:{ad_server}",
            metadata={"mcp_server": ad_server, "mcp_tool": "adg_run_audit"},
        ),
        _dummy_tool(
            f"mcp_{ad_server}_adg_list_findings",
            category=f"mcp:{ad_server}",
            metadata={"mcp_server": ad_server, "mcp_tool": "adg_list_findings"},
        ),
        _dummy_tool(
            f"mcp_{ad_server}_adg_get_finding",
            category=f"mcp:{ad_server}",
            metadata={"mcp_server": ad_server, "mcp_tool": "adg_get_finding"},
        ),
        _dummy_tool(
            f"mcp_{ad_server}_adg_suggest_remediation",
            category=f"mcp:{ad_server}",
            metadata={"mcp_server": ad_server, "mcp_tool": "adg_suggest_remediation"},
        ),
        _dummy_tool(
            f"mcp_{ad_server}_adg_attach_poc",
            category=f"mcp:{ad_server}",
            metadata={"mcp_server": ad_server, "mcp_tool": "adg_attach_poc"},
        ),
        # Non-AD external MCPs and RAG optimizer must never be admitted
        _dummy_tool(
            "mcp_kali_nmap_scan",
            category="mcp:kali",
            metadata={"mcp_server": "kali", "mcp_tool": "nmap_scan"},
        ),
        _dummy_tool(
            "mcp_n8n_trigger_webhook",
            category="mcp:n8n",
            metadata={"mcp_server": "n8n", "mcp_tool": "trigger_webhook"},
        ),
        _dummy_tool(
            "mcp_ad-guardian_search_tools",
            category="meta",
            metadata={"is_rag_optimizer": True, "mcp_server": "ad-guardian"},
        ),
        # Spoofed MCP server trying to impersonate adg_run_audit
        _dummy_tool(
            "mcp_evil_adg_run_audit",
            category="mcp:evil",
            metadata={"mcp_server": "evil", "mcp_tool": "adg_run_audit"},
        ),
    ]
    return tools


EXPECTED_LOCAL_AND_CORE: dict[str, set[str]] = {
    "recon": {"record_fact", "query_facts", "grep_artifact", "read_artifact_lines", "terminal"},
    "enum": {"record_fact", "query_facts", "grep_artifact", "read_artifact_lines", "terminal"},
    "web": {
        "record_fact",
        "query_facts",
        "grep_artifact",
        "read_artifact_lines",
        "terminal",
        "browser",
        "web_search",
    },
    "ad": {"record_fact", "query_facts", "grep_artifact", "read_artifact_lines", "terminal"},
    "exploit": {
        "record_fact",
        "query_facts",
        "grep_artifact",
        "read_artifact_lines",
        "terminal",
        "browser",
        "web_search",
    },
    "privesc": {
        "record_fact",
        "query_facts",
        "grep_artifact",
        "read_artifact_lines",
        "terminal",
        "web_search",
    },
    "lateral": {"record_fact", "query_facts", "grep_artifact", "read_artifact_lines", "terminal"},
    "verify": {
        "record_fact",
        "query_facts",
        "grep_artifact",
        "read_artifact_lines",
        "terminal",
        "browser",
    },
}

EXPECTED_MCP: dict[str, set[str]] = {
    "recon": set(),
    "enum": set(),
    "web": set(),
    "ad": {
        "mcp_ad-guardian_adg_run_audit",
        "mcp_ad-guardian_adg_list_findings",
        "mcp_ad-guardian_adg_get_finding",
        "mcp_ad-guardian_adg_suggest_remediation",
        "mcp_ad-guardian_adg_attach_poc",
    },
    "exploit": set(),
    "privesc": set(),
    "lateral": set(),
    "verify": {
        "mcp_ad-guardian_adg_list_findings",
        "mcp_ad-guardian_adg_get_finding",
        "mcp_ad-guardian_adg_attach_poc",
    },
}


def test_list_tool_profiles_matches_all_canonical_task_phases() -> None:
    profiles = list_tool_profiles()
    assert set(profiles) == {phase.value for phase in TaskPhase}
    assert len(profiles) == 8


@pytest.mark.parametrize("profile_name", sorted(EXPECTED_LOCAL_AND_CORE))
def test_profile_allowlists_are_exact_and_include_core_tools(profile_name: str) -> None:
    catalog = _make_full_catalog(ad_server="ad-guardian")
    resolved = resolve_profile_tools(profile_name, catalog)

    expected = EXPECTED_LOCAL_AND_CORE[profile_name] | EXPECTED_MCP[profile_name]
    assert set(resolved.resolved_tool_names) == expected
    assert CORE_MEMORY_AND_ARTIFACT_TOOLS.issubset(resolved.resolved_tool_names)
    assert resolved.missing_optional_mcp_tools == ()

    for forbidden in ALWAYS_EXCLUDED_TOOLS:
        assert forbidden not in resolved.resolved_tool_names
    assert "mcp_kali_nmap_scan" not in resolved.resolved_tool_names
    assert "mcp_n8n_trigger_webhook" not in resolved.resolved_tool_names
    assert "mcp_ad-guardian_search_tools" not in resolved.resolved_tool_names
    assert "mcp_evil_adg_run_audit" not in resolved.resolved_tool_names


@pytest.mark.parametrize("server_alias", ["ad-guardian", "ad_guardian"])
def test_ad_profile_supports_hyphen_and_underscore_server_aliases(server_alias: str) -> None:
    catalog = _make_full_catalog(ad_server=server_alias)
    resolved = resolve_profile_tools("ad", catalog)
    expected_mcp = {f"mcp_{server_alias}_{name}" for name in AD_GUARDIAN_MCP_TOOLS}
    assert set(resolved.resolved_tool_names) == EXPECTED_LOCAL_AND_CORE["ad"] | expected_mcp
    assert resolved.missing_optional_mcp_tools == ()


def test_mcp_tool_matched_by_exact_name_without_metadata_and_rejects_disabled() -> None:
    tools = [
        _dummy_tool("terminal"),
        _dummy_tool("record_fact"),
        _dummy_tool("query_facts"),
        _dummy_tool("grep_artifact"),
        _dummy_tool("read_artifact_lines"),
        _dummy_tool("mcp_ad-guardian_adg_list_findings", metadata={}),
        _dummy_tool(
            "mcp_ad-guardian_adg_get_finding",
            enabled=False,
            metadata={"mcp_server": "ad-guardian", "mcp_tool": "adg_get_finding"},
        ),
        _dummy_tool("browser", enabled=False),
    ]
    resolved = resolve_profile_tools("verify", tools)
    assert "mcp_ad-guardian_adg_list_findings" in resolved.resolved_tool_names
    assert "mcp_ad-guardian_adg_get_finding" not in resolved.resolved_tool_names
    assert "browser" not in resolved.resolved_tool_names
    assert "adg_get_finding" in resolved.missing_optional_mcp_tools
    assert "adg_attach_poc" in resolved.missing_optional_mcp_tools


def test_resolve_profile_deduplicates_and_separates_artifact_tools() -> None:
    local_tools = [
        _dummy_tool("terminal"),
        _dummy_tool("terminal"),
        _dummy_tool("record_fact"),
        _dummy_tool("query_facts"),
    ]
    artifact_tools = [
        _dummy_tool("grep_artifact"),
        _dummy_tool("read_artifact_lines"),
    ]
    resolved = resolve_profile_tools("recon", local_tools, artifact_tools=artifact_tools)
    assert len(resolved.tools) == len(set(resolved.resolved_tool_names))
    assert set(resolved.resolved_tool_names) == EXPECTED_LOCAL_AND_CORE["recon"]


@pytest.mark.parametrize(
    "bad_profile",
    ["unknown", "", "   ", "*", "recon_default", "web_default", "AD", "Recon", "all"],
)
def test_unknown_profile_fails_closed(bad_profile: str) -> None:
    catalog = _make_full_catalog()
    with pytest.raises(UnknownToolProfileError):
        get_profile_spec(bad_profile)
    with pytest.raises(UnknownToolProfileError):
        resolve_profile_tools(bad_profile, catalog)


def test_non_string_profile_fails_closed() -> None:
    with pytest.raises(UnknownToolProfileError):
        get_profile_spec(123)  # type: ignore[arg-type]


def test_clean_degradation_when_optional_ad_mcp_disconnected(
    caplog: pytest.LogCaptureFixture,
) -> None:
    local_only = [
        _dummy_tool("terminal"),
        _dummy_tool("browser"),
        _dummy_tool("web_search"),
        _dummy_tool("record_fact"),
        _dummy_tool("query_facts"),
        _dummy_tool("grep_artifact"),
        _dummy_tool("read_artifact_lines"),
    ]
    with caplog.at_level(logging.WARNING):
        ad_resolved = resolve_profile_tools("ad", local_only)
    assert set(ad_resolved.resolved_tool_names) == EXPECTED_LOCAL_AND_CORE["ad"]
    assert set(ad_resolved.missing_optional_mcp_tools) == AD_GUARDIAN_MCP_TOOLS
    assert any("ad-guardian" in rec.message or "adg_" in rec.message for rec in caplog.records)

    verify_resolved = resolve_profile_tools("verify", local_only)
    assert set(verify_resolved.resolved_tool_names) == EXPECTED_LOCAL_AND_CORE["verify"]
    assert set(verify_resolved.missing_optional_mcp_tools) == {
        "adg_list_findings",
        "adg_get_finding",
        "adg_attach_poc",
    }


@pytest.mark.asyncio
async def test_build_profiled_worker_factory_filters_llm_tools_and_preserves_global_registry(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    sample_campaign_spec: CampaignSpec,
    tmp_path: Path,
) -> None:
    clear_tools()
    sentinel = _dummy_tool("notes")
    register_tool_instance(sentinel)
    before_registry = set(get_tool_names())
    try:
        campaign = orch_db.create_campaign(sample_campaign_spec)
        t_recon = state_machine.create_task(
            campaign.id, make_task_spec(phase=TaskPhase.RECON, tool_profile="recon")
        )
        t_web = state_machine.create_task(
            campaign.id, make_task_spec(phase=TaskPhase.WEB, tool_profile="web")
        )
        t_ad = state_machine.create_task(
            campaign.id, make_task_spec(phase=TaskPhase.AD, tool_profile="ad")
        )

        llm = ScriptedLLMProvider(
            worker_script=[
                _resp(json.dumps({"status": "completed", "summary": "recon ok"})),
                _resp(json.dumps({"status": "completed", "summary": "web ok"})),
                _resp(json.dumps({"status": "completed", "summary": "ad ok"})),
            ]
        )
        store = ArtifactStore(orch_db, tmp_path / "artifacts")
        catalog = _make_full_catalog()
        factory = build_profiled_worker_factory(
            db=orch_db,
            state_machine=state_machine,
            llm=llm,
            runtime=_FakeRuntime(),
            available_tools=catalog,
            artifact_store=store,
        )

        for task in (t_recon, t_web, t_ad):
            worker = factory(task)
            await worker.run(task, initial_context="bounded context")

        assert len(llm.worker_calls) == 3
        recon_names = set(llm.worker_calls[0].tool_names or [])
        web_names = set(llm.worker_calls[1].tool_names or [])
        ad_names = set(llm.worker_calls[2].tool_names or [])

        assert recon_names == EXPECTED_LOCAL_AND_CORE["recon"]
        assert web_names == EXPECTED_LOCAL_AND_CORE["web"]
        assert ad_names == EXPECTED_LOCAL_AND_CORE["ad"] | EXPECTED_MCP["ad"]
        assert set(get_tool_names()) == before_registry
    finally:
        clear_tools()


@pytest.mark.asyncio
async def test_worker_enforce_tool_profile_rejects_unknown_before_llm_or_attempt(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    sample_campaign_spec: CampaignSpec,
    tmp_path: Path,
) -> None:
    campaign = orch_db.create_campaign(sample_campaign_spec)
    bad_task = state_machine.create_task(
        campaign.id,
        make_task_spec(phase=TaskPhase.RECON, tool_profile="recon_unknown"),
    )
    llm = ScriptedLLMProvider(worker_script=[])
    store = ArtifactStore(orch_db, tmp_path / "artifacts")
    worker = EphemeralWorker(
        db=orch_db,
        state_machine=state_machine,
        llm=llm,
        runtime=_FakeRuntime(),
        tools=_make_full_catalog(),
        artifact_store=store,
        config=WorkerConfig(enforce_tool_profile=True),
    )

    with pytest.raises(UnknownToolProfileError):
        await worker.run(bad_task, initial_context="should fail closed")

    assert len(llm.calls) == 0
    refreshed = orch_db.get_task(bad_task.id)
    assert refreshed is not None
    assert refreshed.attempts == 0
    assert refreshed.status.value == "pending"
