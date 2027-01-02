"""TDD tests for orchestrator.snapshot (SnapshotBuilder & offline token estimator)."""

from __future__ import annotations

import hashlib
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

from orchestrator.contracts import (
    CampaignRecord,
    FailedAttemptRecord,
    TaskPhase,
    TaskStatus,
)
from orchestrator.db import OrchestratorDB
from orchestrator.snapshot import (
    STRATEGIST_QUOTAS,
    WORKER_QUOTAS,
    SnapshotBuilder,
    estimate_tokens,
    truncate_text_to_tokens,
)
from orchestrator.state_machine import CampaignNotFoundError, TaskStateMachine
from pentestagent.store.sqlite_store import FactStore

from .conftest import make_task_spec


def _make_fact_store(tmp_path: Path) -> FactStore:
    return FactStore(tmp_path / "orchestrator.db")


def _populate_heavy_state(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    fact_store: FactStore,
    campaign_id: str,
) -> list[str]:
    """Populate 500 facts, 200 failed attempts, and 80+ tasks deterministically."""
    # 500 facts total: 150 hosts, 200 services, 50 credentials, 100 findings.
    for i in range(150):
        host = f"10.10.{i // 250}.{(i % 250) + 1}"
        fact_store.upsert_host(host, os=f"Linux 5.{i % 10}", scope_tag="internal")

    for i in range(200):
        host = f"10.10.0.{(i % 50) + 1}"
        fact_store.upsert_service(
            host,
            port=1000 + i,
            proto="tcp",
            service=f"svc{i % 20}",
            version=f"1.{i}.0",
            banner=f"Banner detail for service {i} on {host} with extra metadata",
        )

    for i in range(50):
        fact_store.upsert_credential(
            username=f"user{i}",
            secret_type="password",
            secret_ref_or_redacted=f"ref:vault/cred-{i}",
            source=f"dump-{i % 5}",
            valid=(i % 3 == 0),
        )

    severities = ["critical", "high", "medium", "low", "info"]
    for i in range(100):
        sev = severities[i % len(severities)]
        target = f"10.10.0.{(i % 50) + 1}"
        fact_store.upsert_finding(
            title=f"Finding {i:03d} ({sev}) misconfiguration on {target}",
            severity=sev,
            target=target,
            status="confirmed" if i % 4 == 0 else "open",
            verified=(i % 4 == 0),
            evidence_cmd=f"check --id {i}",
            evidence_output=f"output evidence line for finding {i}",
            source_tool="scanner",
        )

    # 80 tasks across statuses.
    task_ids: list[str] = []
    for i in range(80):
        host = f"10.10.0.{(i % 10) + 1}"
        t = state_machine.create_task(
            campaign_id,
            make_task_spec(
                host=host,
                phase=TaskPhase.ENUM if i % 2 == 0 else TaskPhase.WEB,
                objective=f"Task {i:02d}: enumerate exposed surface and verify weakness on {host}",
                priority=(i % 100) + 1,
                max_attempts=3,
            ),
            task_id=f"task-{i:03d}",
        )
        task_ids.append(t.id)
        if i % 10 == 0:
            state_machine.transition_task(t.id, TaskStatus.RUNNING, reason="active")
        elif i % 10 == 1:
            state_machine.transition_task(t.id, TaskStatus.RUNNING, reason="run")
            state_machine.transition_task(
                t.id, TaskStatus.COMPLETED, reason="done", result_summary=f"Completed {i}"
            )
        elif i % 10 == 2:
            state_machine.transition_task(t.id, TaskStatus.RUNNING, reason="run")
            state_machine.transition_task(
                t.id, TaskStatus.STUCK, reason="loop detected", last_error="repeat"
            )
        elif i % 10 == 3:
            state_machine.transition_task(t.id, TaskStatus.RUNNING, reason="run")
            state_machine.transition_task(
                t.id, TaskStatus.FAILED, reason="timeout", last_error="timed out"
            )

    # 200 failed attempts spread across hosts/services with repeats.
    for i in range(200):
        host = f"10.10.0.{(i % 10) + 1}"
        service = f"http-{i % 4}"
        technique = f"payload-variant-{i % 8}"
        orch_db.record_failed_attempt(
            campaign_id,
            task_ids[i % len(task_ids)],
            FailedAttemptRecord(
                host=host,
                service=service,
                technique=technique,
                reason=f"Blocked by WAF rule set {i % 5} on endpoint /api/v{i % 3}",
            ),
        )

    return task_ids


def test_estimate_tokens_is_100_percent_offline_and_deterministic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Estimator must never import tiktoken or open network sockets."""

    def _forbidden_connect(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network access is forbidden during estimate_tokens")

    monkeypatch.setattr(socket, "create_connection", _forbidden_connect)
    monkeypatch.setitem(sys.modules, "tiktoken", None)

    sample = (
        "Host 10.10.10.10: open 22/tcp (OpenSSH 8.9p1), 443/tcp (nginx 1.24). "
        "CRITICAL finding: SQLi on /api/login?user=admin'--"
    )
    first = estimate_tokens(sample)
    second = estimate_tokens(sample)
    assert first == second
    assert first > 0
    assert estimate_tokens("") == 0

    # Strict monotonicity across prefixes.
    prev = 0
    for idx in range(len(sample) + 1):
        cur = estimate_tokens(sample[:idx])
        assert cur >= prev
        prev = cur

    # Truncation obeys token bound strictly.
    clipped = truncate_text_to_tokens(sample, 12)
    assert estimate_tokens(clipped) <= 12
    assert clipped.endswith("...")
    assert truncate_text_to_tokens(sample, 0) == ""
    assert truncate_text_to_tokens("", 10) == ""
    assert truncate_text_to_tokens(sample, 500) == sample


def test_strategist_snapshot_byte_for_byte_determinism(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    fact_store = _make_fact_store(tmp_path)
    _populate_heavy_state(orch_db, state_machine, fact_store, created_campaign.id)
    builder = SnapshotBuilder(orch_db, fact_store)

    snap1 = builder.build_strategist_snapshot(
        created_campaign.id, planner_cycle=3, max_planner_cycles=20
    )
    snap2 = builder.build_strategist_snapshot(
        created_campaign.id, planner_cycle=3, max_planner_cycles=20
    )

    h1 = hashlib.sha256(snap1.text.encode("utf-8")).hexdigest()
    h2 = hashlib.sha256(snap2.text.encode("utf-8")).hexdigest()
    assert snap1.text == snap2.text
    assert h1 == h2
    assert snap1.total_tokens == snap2.total_tokens
    assert snap1.sections == snap2.sections


def test_strategist_snapshot_hard_cap_2100_with_500_facts_and_200_failures(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    fact_store = _make_fact_store(tmp_path)
    _populate_heavy_state(orch_db, state_machine, fact_store, created_campaign.id)
    summary = fact_store.get_summary()
    total_facts = (
        summary["hosts"]
        + summary["services"]
        + summary["credentials"]
        + summary["findings_total"]
    )
    assert total_facts == 500

    assert STRATEGIST_QUOTAS.max_total_tokens == 2100
    assert STRATEGIST_QUOTAS.objective_budget_tokens == 220
    assert STRATEGIST_QUOTAS.facts_tokens == 910
    assert STRATEGIST_QUOTAS.tasks_tokens == 470
    assert STRATEGIST_QUOTAS.failed_attempts_tokens == 500
    assert (
        STRATEGIST_QUOTAS.objective_budget_tokens
        + STRATEGIST_QUOTAS.facts_tokens
        + STRATEGIST_QUOTAS.tasks_tokens
        + STRATEGIST_QUOTAS.failed_attempts_tokens
        == 2100
    )

    builder = SnapshotBuilder(orch_db, fact_store)
    snap = builder.build_strategist_snapshot(
        created_campaign.id, planner_cycle=2, max_planner_cycles=10
    )

    assert snap.mode == "strategist"
    assert snap.max_tokens == 2100
    assert snap.total_tokens <= 2100
    assert estimate_tokens(snap.text) <= 2100

    # Per-section fixed ceilings strictly enforced.
    assert snap.sections["objective_budget"].max_tokens == STRATEGIST_QUOTAS.objective_budget_tokens
    assert snap.sections["facts"].max_tokens == STRATEGIST_QUOTAS.facts_tokens
    assert snap.sections["tasks"].max_tokens == STRATEGIST_QUOTAS.tasks_tokens
    assert snap.sections["failed_attempts"].max_tokens == STRATEGIST_QUOTAS.failed_attempts_tokens
    for sec in snap.sections.values():
        assert sec.tokens <= sec.max_tokens

    # Omission markers explicitly report how many records were dropped.
    assert snap.sections["facts"].total == 500
    assert snap.sections["facts"].omitted > 0
    assert (
        f"[omitted {snap.sections['facts'].omitted} of 500 facts]" in snap.text
    )
    assert snap.sections["tasks"].total == 80
    assert snap.sections["tasks"].omitted > 0
    assert (
        f"[omitted {snap.sections['tasks'].omitted} of 80 tasks]" in snap.text
    )
    assert snap.sections["failed_attempts"].total == 200
    assert snap.sections["failed_attempts"].omitted > 0
    assert (
        f"[omitted {snap.sections['failed_attempts'].omitted} of 200 failed_attempts]"
        in snap.text
    )


def test_worker_context_hard_cap_1500_and_host_prioritization(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    fact_store = _make_fact_store(tmp_path)
    _populate_heavy_state(orch_db, state_machine, fact_store, created_campaign.id)

    # Insert distinctive fact & failure on focus host not in top-ID positions.
    focus_host = "10.10.99.77"
    fact_store.upsert_host(focus_host, os="Windows Server 2022")
    fact_store.upsert_service(focus_host, 445, service="smb", version="SMBv3")
    fact_store.upsert_finding(
        title="FOCUS_HOST_LOW_MARKER",
        severity="low",
        target=focus_host,
        verified=False,
    )
    focus_task = state_machine.create_task(
        created_campaign.id,
        make_task_spec(host=focus_host, phase=TaskPhase.AD, objective="Enumerate SMB shares"),
        task_id="task-focus-smb",
    )
    orch_db.record_failed_attempt(
        created_campaign.id,
        focus_task.id,
        FailedAttemptRecord(
            host=focus_host,
            service="smb",
            technique="null-session-bind",
            reason="STATUS_ACCESS_DENIED",
        ),
    )

    builder = SnapshotBuilder(orch_db, fact_store)
    ctx = builder.build_worker_context(created_campaign.id, focus_task)

    assert ctx.mode == "worker"
    assert ctx.task_id == focus_task.id
    assert ctx.max_tokens == 1500
    assert ctx.total_tokens <= 1500
    assert estimate_tokens(ctx.text) <= 1500
    assert ctx.sections["objective_budget"].max_tokens == WORKER_QUOTAS.objective_budget_tokens
    for sec in ctx.sections.values():
        assert sec.tokens <= sec.max_tokens

    # Focus host facts & negative memory must be prioritized ahead of unrelated hosts.
    assert "FOCUS_HOST_LOW_MARKER" in ctx.text
    assert "null-session-bind" in ctx.text
    assert "STATUS_ACCESS_DENIED" in ctx.text


def test_fact_prioritization_verified_critical_and_valid_creds_first(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    fact_store = _make_fact_store(tmp_path)
    for i in range(120):
        fact_store.upsert_host(f"10.20.0.{i + 1}", os="Unknown")

    fact_store.upsert_finding(
        title="LOW_NOISE_FINDING",
        severity="low",
        target="10.20.0.1",
        verified=False,
    )
    fact_store.upsert_finding(
        title="CRITICAL_VERIFIED_RCE",
        severity="critical",
        target="10.20.0.2",
        verified=True,
        evidence_cmd="curl /rce",
        evidence_output="uid=0(root)",
    )
    fact_store.upsert_credential(
        username="svc_backup",
        secret_type="password",
        secret_ref_or_redacted="ref:vault/svc_backup",
        source="gpp",
        valid=True,
    )

    builder = SnapshotBuilder(orch_db, fact_store)
    snap = builder.build_strategist_snapshot(created_campaign.id)

    pos_crit = snap.text.index("CRITICAL_VERIFIED_RCE")
    pos_cred = snap.text.index("svc_backup")
    pos_low = snap.text.index("LOW_NOISE_FINDING")
    assert pos_crit < pos_cred < pos_low


def test_negative_memory_grouped_by_host_and_service_with_dedup_counts(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    fact_store = _make_fact_store(tmp_path)
    t1 = state_machine.create_task(created_campaign.id, make_task_spec(host="10.10.10.5"))
    t2 = state_machine.create_task(created_campaign.id, make_task_spec(host="10.10.10.8"))

    # Duplicate identical failure 3 times on same host/service.
    for _ in range(3):
        orch_db.record_failed_attempt(
            created_campaign.id,
            t1.id,
            FailedAttemptRecord(
                host="10.10.10.5",
                service="http",
                technique="sqli-time-based",
                reason="WAF returned 403",
            ),
        )
    orch_db.record_failed_attempt(
        created_campaign.id,
        t2.id,
        FailedAttemptRecord(
            host="10.10.10.8",
            service="ssh",
            technique="password-spray",
            reason="account lockout policy",
        ),
    )

    builder = SnapshotBuilder(orch_db, fact_store)
    snap = builder.build_strategist_snapshot(created_campaign.id)

    assert "[10.10.10.5 | http]" in snap.text
    assert "sqli-time-based" in snap.text
    assert "x3" in snap.text
    assert "[10.10.10.8 | ssh]" in snap.text
    assert snap.sections["failed_attempts"].total == 4
    assert snap.sections["failed_attempts"].included == 4
    assert snap.sections["failed_attempts"].omitted == 0


def test_snapshot_redacts_secrets_and_handles_hostile_strings(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    tmp_path: Path,
) -> None:
    from orchestrator.contracts import CampaignSpec

    secret_key = "sk-ant-api03-SECRETTOKEN1234567890ABCDEF"
    campaign = orch_db.create_campaign(
        CampaignSpec(
            name="Redaction Test",
            objective=f"Audit target with leaked {secret_key} " + ("A" * 3500),
            target_scope=["10.10.10.10"],
            max_cost_usd=5.0,
            max_steps=50,
        )
    )
    t = state_machine.create_task(
        campaign.id,
        make_task_spec(host="10.10.10.10", objective=f"Check {secret_key}"),
    )
    orch_db.record_failed_attempt(
        campaign.id,
        t.id,
        FailedAttemptRecord(
            host="10.10.10.10",
            service="http",
            technique=f"bearer {secret_key}",
            reason="Failed with " + ("B" * 950),
        ),
    )
    fact_store = _make_fact_store(tmp_path)
    fact_store.upsert_finding(
        title=f"Leaked {secret_key}",
        severity="high",
        target="10.10.10.10",
        verified=True,
        evidence_cmd=f"echo {secret_key}",
        evidence_output="found",
    )

    builder = SnapshotBuilder(orch_db, fact_store)
    snap = builder.build_strategist_snapshot(campaign.id)

    assert secret_key not in snap.text
    assert "[REDACTED]" in snap.text
    assert snap.total_tokens <= 2100
    for sec in snap.sections.values():
        assert sec.tokens <= sec.max_tokens


def test_snapshot_empty_campaign_and_missing_campaign_error(
    orch_db: OrchestratorDB,
    created_campaign: CampaignRecord,
) -> None:
    builder = SnapshotBuilder(orch_db, fact_store=None)
    snap = builder.build_strategist_snapshot(created_campaign.id)

    assert snap.total_tokens <= 2100
    assert "(none)" in snap.text
    assert snap.sections["facts"].total == 0
    assert snap.sections["tasks"].total == 0
    assert snap.sections["failed_attempts"].total == 0

    with pytest.raises(CampaignNotFoundError):
        builder.build_strategist_snapshot("camp-does-not-exist")


def test_snapshot_edge_cases_quotas_truncation_and_artifact_id(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    from orchestrator.contracts import ArtifactRecord
    from orchestrator.snapshot import (
        SnapshotQuotas,
        _clean_line,
        _pack_lines_with_omission,
    )

    # SnapshotQuotas rejects invalid values.
    with pytest.raises(ValueError):
        SnapshotQuotas(
            max_total_tokens=0,
            objective_budget_tokens=1,
            facts_tokens=1,
            tasks_tokens=1,
            failed_attempts_tokens=1,
        )
    with pytest.raises(ValueError):
        SnapshotQuotas(
            max_total_tokens=True,  # type: ignore[arg-type]
            objective_budget_tokens=1,
            facts_tokens=1,
            tasks_tokens=1,
            failed_attempts_tokens=1,
        )

    assert _clean_line(None) == ""
    assert _clean_line("abcdef", max_chars=3) == "abc"

    # Tiny section budget where omission footer barely overflows.
    text_tiny, inc_tiny, omit_tiny = _pack_lines_with_omission(
        header="## Tiny",
        entries=[("- entry one", 1), ("- entry two", 1)],
        total_records=2,
        kind="items",
        max_tokens=4,
    )
    assert estimate_tokens(text_tiny) <= 4
    assert inc_tiny == 0 and omit_tiny == 2

    # Tiny quotas forcing budget trimming across all 4 sections.
    tiny_quotas = SnapshotQuotas(
        max_total_tokens=20,
        objective_budget_tokens=15,
        facts_tokens=15,
        tasks_tokens=15,
        failed_attempts_tokens=15,
    )
    t = state_machine.create_task(created_campaign.id, make_task_spec(host="10.10.10.50"))
    art_id = "art-snapshot-001"
    orch_db.record_artifact(
        ArtifactRecord(
            id=art_id,
            campaign_id=created_campaign.id,
            task_id=t.id,
            step_number=1,
            tool_name="probe",
            command_hash="a" * 64,
            exit_code=1,
            file_path="loot/probe.txt",
            byte_size=10,
            line_count=1,
            sha256="b" * 64,
        )
    )
    orch_db.record_failed_attempt(
        created_campaign.id,
        t.id,
        FailedAttemptRecord(
            host="10.10.10.50",
            service="http",
            technique="fuzz",
            reason="403 forbidden",
            evidence_artifact_id=art_id,
        ),
    )
    orch_db.record_failed_attempt(
        created_campaign.id,
        t.id,
        FailedAttemptRecord(
            host="10.10.10.50",
            service="http",
            technique="fuzz",
            reason="403 forbidden",
            evidence_artifact_id=art_id,
        ),
    )

    fact_store = _make_fact_store(tmp_path)
    builder = SnapshotBuilder(orch_db, fact_store)
    snap_with_art = builder.build_strategist_snapshot(
        created_campaign.id, planner_cycle=1
    )
    assert f"art={art_id}" in snap_with_art.text
    assert "x2" in snap_with_art.text

    tiny_builder = SnapshotBuilder(
        orch_db, fact_store, strategist_quotas=tiny_quotas
    )
    tiny_snap = tiny_builder.build_strategist_snapshot(created_campaign.id)
    assert tiny_snap.total_tokens <= 20
    assert estimate_tokens(tiny_snap.text) <= 20


def test_budget_line_unambiguous_format_and_runtime_capabilities(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    tmp_path: Path,
) -> None:
    from orchestrator.contracts import CampaignSpec

    campaign = orch_db.create_campaign(
        CampaignSpec(
            name="Budget Clarity",
            objective="Verify unambiguous budget percentage and runtime line",
            target_scope=["10.10.10.10"],
            max_cost_usd=3.0,
            max_steps=400,
        )
    )
    orch_db.record_campaign_usage(campaign.id, delta_steps=12, delta_cost_usd=0.03)
    task = state_machine.create_task(
        campaign.id, make_task_spec(host="10.10.10.10", phase=TaskPhase.RECON)
    )
    fact_store = _make_fact_store(tmp_path)

    # Without runtime_capabilities -> Runtime: line omitted
    builder_no_rt = SnapshotBuilder(orch_db, fact_store)
    snap_no_rt = builder_no_rt.build_strategist_snapshot(campaign.id)
    assert (
        "Budget: $0.0300 used / $3.0000 max ($2.9700 remaining, 99.0% left) | "
        "Steps: 12 used / 400 max (388 remaining)"
    ) in snap_no_rt.text
    assert "\nRuntime:" not in snap_no_rt.text

    # With runtime_capabilities (including secret & long text) -> redacted & clipped to 300
    secret = "sk-proj-SUPERSECRETVALUE9999999999"
    tool_inv = "Tools: nmap, netexec, curl, smbclient(impacket), python3 | Missing: rpcclient, ldapsearch, kerbrute, smbmap"
    long_caps = (
        f"LocalRuntime (non-root, no sudo/raw-sockets/privileged-ports, "
        f"no background daemons, argv-only) | {tool_inv} token={secret} " + ("x" * 200)
    )
    builder_rt = SnapshotBuilder(
        orch_db, fact_store, runtime_capabilities=long_caps
    )
    strat_snap = builder_rt.build_strategist_snapshot(campaign.id)
    worker_snap = builder_rt.build_worker_context(campaign.id, task)

    for snap, cap in ((strat_snap, 2100), (worker_snap, 1500)):
        assert snap.total_tokens <= cap
        assert secret not in snap.text
        rt_lines = [line for line in snap.text.splitlines() if line.startswith("Runtime: ")]
        assert len(rt_lines) == 1
        rt_value = rt_lines[0][len("Runtime: ") :]
        assert "LocalRuntime (non-root" in rt_value
        assert "Missing: rpcclient" in rt_value
        assert len(rt_value) <= 300

    # Clean simple capabilities string
    builder_clean = SnapshotBuilder(
        orch_db,
        fact_store,
        runtime_capabilities="DockerRuntime (containerized)",
    )
    assert "Runtime: DockerRuntime (containerized)" in builder_clean.build_strategist_snapshot(
        campaign.id
    ).text
    assert "Runtime: DockerRuntime (containerized)" in builder_clean.build_worker_context(
        campaign.id, task
    ).text


def test_strategist_tasks_section_balances_pending_and_recent_with_queue_summary(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
    tmp_path: Path,
) -> None:
    fact_store = _make_fact_store(tmp_path)
    for idx in range(20):
        state_machine.create_task(
            created_campaign.id,
            make_task_spec(
                host=f"10.10.10.{idx + 1}",
                phase=TaskPhase.ENUM,
                priority=90 - idx,
                objective=f"Pending enum task number {idx} on target host",
            ),
            task_id=f"task-pend-{idx:02d}",
        )
    recent_specs = [
        ("task-rec-comp", TaskStatus.COMPLETED),
        ("task-rec-fail", TaskStatus.FAILED),
        ("task-rec-stuck", TaskStatus.STUCK),
    ]
    for tid, target_status in recent_specs:
        t = state_machine.create_task(
            created_campaign.id,
            make_task_spec(
                host="10.10.20.1",
                phase=TaskPhase.RECON,
                priority=50,
                objective=f"Recent finished task {tid}",
            ),
            task_id=tid,
        )
        state_machine.transition_task(t.id, TaskStatus.RUNNING, reason="run")
        state_machine.transition_task(
            t.id, target_status, reason="done", result_summary=f"Summary {tid}"
        )

    builder = SnapshotBuilder(orch_db, fact_store)
    snap = builder.build_strategist_snapshot(created_campaign.id, planner_cycle=5)
    assert snap.total_tokens <= 2100
    assert (
        "Queue: active=0 pending=20 completed=1 failed=1 stuck=1 cancelled=0"
        in snap.text
    )
    assert "task-pend-00" in snap.text
    assert "task-rec-comp" in snap.text
    assert "task-rec-fail" in snap.text
    assert "task-rec-stuck" in snap.text
