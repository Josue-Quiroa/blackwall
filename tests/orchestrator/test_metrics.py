"""TDD tests for Phase 6 CampaignMetricsAnalyzer, KPI math, read-only access, and CLI report."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

from orchestrator import (
    EXIT_INVALID_ARGS,
    EXIT_OK,
    ArtifactRecord,
    CampaignBenchmarkReport,
    CampaignMetricsAnalyzer,
    CampaignNotFoundError,
    CampaignSpec,
    CampaignStatus,
    FailedAttemptRecord,
    OrchestratorDB,
    TaskPhase,
    TaskStateMachine,
    TaskStatus,
    handle_campaign_command,
)
from pentestagent.interface.main import parse_arguments
from tests.orchestrator.conftest import make_task_spec


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _parse_campaign(argv: list[str], monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(sys, "argv", ["pentestagent", *argv])
    _parser, args = parse_arguments()
    return args


def _seed_full_campaign(db: OrchestratorDB) -> str:
    """Seed a multi-phase campaign with exact telemetry covering all KPIs."""
    sm = TaskStateMachine(db)
    campaign = db.create_campaign(
        CampaignSpec(
            name="Full Benchmark Lab",
            objective="Validate all Phase 6 KPIs across phases.",
            target_scope=["10.99.0.10", "10.99.0.11"],
            max_cost_usd=20.0,
            max_steps=100,
        ),
        campaign_id="camp-full-01",
    )
    cid = campaign.id

    t_recon = sm.create_task(
        cid,
        make_task_spec(
            host="10.99.0.10",
            phase=TaskPhase.RECON,
            tool_profile="recon",
            objective="Initial port scan",
        ),
        task_id="task-recon",
    )
    t_web = sm.create_task(
        cid,
        make_task_spec(
            host="10.99.0.10",
            phase=TaskPhase.WEB,
            tool_profile="web",
            objective="Enumerate HTTP endpoints",
            depends_on=[t_recon.id],
        ),
        task_id="task-web",
    )
    t_ad = sm.create_task(
        cid,
        make_task_spec(
            host="10.99.0.11",
            phase=TaskPhase.AD,
            tool_profile="ad",
            objective="Audit AD ACLs",
            depends_on=[t_recon.id],
            max_attempts=1,
        ),
        task_id="task-ad",
    )
    t_priv = sm.create_task(
        cid,
        make_task_spec(
            host="10.99.0.10",
            phase=TaskPhase.PRIVESC,
            tool_profile="privesc",
            objective="Check local privilege escalation",
            depends_on=[t_web.id],
        ),
        task_id="task-priv",
    )
    t_verify = sm.create_task(
        cid,
        make_task_spec(
            host="10.99.0.11",
            phase=TaskPhase.VERIFY,
            tool_profile="verify",
            objective="Optional cancelled verification",
        ),
        task_id="task-verify",
    )

    # Task transitions: completed, stuck, exhausted, failed, cancelled
    sm.transition_task(t_recon.id, TaskStatus.RUNNING, reason="start")
    db.append_task_event(
        cid,
        t_recon.id,
        "worker_started",
        from_status=TaskStatus.PENDING,
        to_status=TaskStatus.RUNNING,
        payload={"attempt": 1},
    )
    db.append_task_event(
        cid,
        t_recon.id,
        "llm_call",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "role": "worker",
            "model": "test-model",
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "total_tokens": 120,
            "cost_usd": 0.10,
            "step_number": 1,
            "phase": "recon",
            "attempt": 1,
            "tokens_estimated": False,
        },
    )
    db.append_task_event(
        cid,
        t_recon.id,
        "llm_call",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "role": "worker",
            "model": "test-model",
            "prompt_tokens": 200,
            "completion_tokens": 40,
            "total_tokens": 240,
            "cost_usd": 0.20,
            "step_number": 2,
            "phase": "recon",
            "attempt": 1,
            "tokens_estimated": False,
        },
    )
    db.record_artifact(
        ArtifactRecord(
            id="art-1",
            campaign_id=cid,
            task_id=t_recon.id,
            step_number=1,
            tool_name="terminal",
            command_hash=_sha256("nmap 10.99.0.10"),
            exit_code=0,
            file_path=f"campaigns/{cid}/artifacts/{t_recon.id}/1_terminal.log",
            byte_size=12000,
            line_count=300,
            sha256=_sha256("raw-artifact-1"),
        )
    )
    db.append_task_event(
        cid,
        t_recon.id,
        "artifact_offloaded",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "artifact_id": "art-1",
            "tool_name": "terminal",
            "step_number": 1,
            "raw_bytes": 12000,
            "preview_bytes": 2000,
            "bytes_saved": 10000,
            "line_count": 300,
        },
    )
    db.append_task_event(
        cid,
        t_recon.id,
        "artifact_excavated",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "tool_name": "grep_artifact",
            "artifact_id": "art-1",
            "step_number": 2,
            "success": True,
        },
    )
    db.append_task_event(
        cid,
        t_recon.id,
        "artifact_excavated",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "tool_name": "read_artifact_lines",
            "artifact_id": "art-1",
            "step_number": 2,
            "success": True,
        },
    )
    sm.transition_task(
        t_recon.id,
        TaskStatus.COMPLETED,
        reason="done",
        result_summary="Ports mapped",
        delta_steps=2,
        delta_cost_usd=0.30,
    )

    # Web task: stuck
    sm.transition_task(t_web.id, TaskStatus.RUNNING, reason="start")
    db.append_task_event(
        cid,
        t_web.id,
        "worker_started",
        from_status=TaskStatus.PENDING,
        to_status=TaskStatus.RUNNING,
        payload={"attempt": 1},
    )
    db.append_task_event(
        cid,
        t_web.id,
        "llm_call",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "role": "worker",
            "model": "test-model",
            "prompt_tokens": 300,
            "completion_tokens": 60,
            "total_tokens": 360,
            "cost_usd": 0.30,
            "step_number": 1,
            "phase": "web",
            "attempt": 1,
            "tokens_estimated": False,
        },
    )
    db.append_task_event(
        cid,
        t_web.id,
        "llm_call",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "role": "worker_closing",
            "model": "test-model",
            "prompt_tokens": 400,
            "completion_tokens": 80,
            "total_tokens": 480,
            "cost_usd": 0.40,
            "step_number": 1,
            "phase": "web",
            "attempt": 1,
            "tokens_estimated": False,
        },
    )
    db.record_failed_attempt(
        cid,
        t_web.id,
        FailedAttemptRecord(
            host="10.99.0.10",
            service="terminal",
            technique='{"command": "gobuster dir -u http://10.99.0.10"}',
            reason="403 blocked",
        ),
    )
    sm.transition_task(
        t_web.id,
        TaskStatus.STUCK,
        reason="loop",
        result_summary="Stuck on 403",
        delta_steps=1,
        delta_cost_usd=0.70,
    )

    # AD task: auto-exhausted (max_attempts=1)
    sm.transition_task(t_ad.id, TaskStatus.RUNNING, reason="start")
    db.append_task_event(
        cid,
        t_ad.id,
        "llm_call",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "role": "worker",
            "model": "test-model",
            "prompt_tokens": 500,
            "completion_tokens": 100,
            "total_tokens": 600,
            "cost_usd": 0.50,
            "step_number": 1,
            "phase": "ad",
            "attempt": 1,
            "tokens_estimated": True,
        },
    )
    sm.transition_task(
        t_ad.id,
        TaskStatus.FAILED,
        reason="timeout",
        result_summary="AD unreachable",
        delta_steps=1,
        delta_cost_usd=0.50,
    )

    # Privesc task: failed (non-exhausted)
    sm.transition_task(t_priv.id, TaskStatus.RUNNING, reason="start")
    db.append_task_event(
        cid,
        t_priv.id,
        "tool_executed",
        from_status=TaskStatus.RUNNING,
        to_status=TaskStatus.RUNNING,
        payload={
            "tool_name": "terminal",
            "host": "10.99.0.10",
            "technique": '{"command": "sudo -l"}',
            "call_signature": _sha256("sudo -l"),
            "exit_code": 1,
            "step_number": 1,
            "attempt": 1,
        },
    )
    sm.transition_task(
        t_priv.id,
        TaskStatus.FAILED,
        reason="no sudo",
        result_summary="No sudoers entry",
        delta_steps=1,
        delta_cost_usd=0.25,
    )

    # Verify task: cancelled
    sm.transition_task(t_verify.id, TaskStatus.CANCELLED, reason="not needed")

    # Strategist llm_call events (2 calls, total_tokens=[1000, 2000])
    # Anchor one to t_recon (already completed!) to ensure NO false-positive re-execution alert.
    db.append_task_event(
        cid,
        t_recon.id,
        "llm_call",
        from_status=TaskStatus.COMPLETED,
        to_status=TaskStatus.COMPLETED,
        payload={
            "role": "strategist",
            "model": "test-model",
            "prompt_tokens": 800,
            "completion_tokens": 200,
            "total_tokens": 1000,
            "cost_usd": 0.60,
            "attempt": 1,
            "planner_cycle": 1,
            "tokens_estimated": False,
        },
    )
    db.append_task_event(
        cid,
        t_web.id,
        "llm_call",
        from_status=TaskStatus.STUCK,
        to_status=TaskStatus.STUCK,
        payload={
            "role": "strategist",
            "model": "test-model",
            "prompt_tokens": 1500,
            "completion_tokens": 500,
            "total_tokens": 2000,
            "cost_usd": 1.40,
            "attempt": 1,
            "planner_cycle": 2,
            "tokens_estimated": False,
        },
    )

    # Record campaign totals (worker tasks 0.30+0.70+0.50+0.25=1.75 + strategist 2.00 = 3.75)
    db.record_campaign_usage(cid, delta_steps=7, delta_cost_usd=3.75)
    db.update_campaign_status(cid, CampaignStatus.COMPLETED)
    return cid


def test_full_campaign_kpis_and_linear_p95(tmp_path: Path) -> None:
    db_path = tmp_path / "metrics_full.db"
    db = OrchestratorDB(db_path)
    try:
        cid = _seed_full_campaign(db)
    finally:
        db.close()

    analyzer = CampaignMetricsAnalyzer(db_path)
    report = analyzer.analyze(cid)
    assert isinstance(report, CampaignBenchmarkReport)

    # Worker calls: prompt=[100,200,300,400,500], comp=[20,40,60,80,100], total=[120,240,360,480,600]
    # Linear interpolation p95 for n=5: idx = 0.95 * 4 = 3.8
    # p95_prompt = 400 + 0.8 * (500 - 400) = 480.0
    # p95_comp = 80 + 0.8 * (100 - 80) = 96.0
    # p95_total = 480 + 0.8 * (600 - 480) = 576.0
    wt = report.worker_tokens
    assert wt.call_count == 5
    assert wt.total_prompt_tokens == 1500
    assert wt.total_completion_tokens == 300
    assert wt.total_tokens == 1800
    assert wt.avg_prompt_tokens == pytest.approx(300.0)
    assert wt.avg_completion_tokens == pytest.approx(60.0)
    assert wt.avg_total_tokens == pytest.approx(360.0)
    assert wt.p95_prompt_tokens == pytest.approx(480.0)
    assert wt.p95_completion_tokens == pytest.approx(96.0)
    assert wt.p95_total_tokens == pytest.approx(576.0)
    assert wt.max_total_tokens == 600
    assert wt.total_cost_usd == pytest.approx(1.50)
    assert wt.estimated_calls_count == 1

    # Strategist calls: prompt=[800,1500], comp=[200,500], total=[1000,2000]
    # idx = 0.95 * 1 = 0.95
    st = report.strategist_tokens
    assert st.call_count == 2
    assert st.avg_total_tokens == pytest.approx(1500.0)
    assert st.p95_prompt_tokens == pytest.approx(800 + 0.95 * 700)
    assert st.p95_completion_tokens == pytest.approx(200 + 0.95 * 300)
    assert st.p95_total_tokens == pytest.approx(1000 + 0.95 * 1000)
    assert st.max_total_tokens == 2000
    assert st.total_cost_usd == pytest.approx(2.00)

    # Task outcome rates across 5 tasks
    tk = report.tasks
    assert tk.total_tasks == 5
    assert tk.counts_by_status["completed"] == 1
    assert tk.counts_by_status["stuck"] == 1
    assert tk.counts_by_status["exhausted"] == 1
    assert tk.counts_by_status["failed"] == 1
    assert tk.counts_by_status["cancelled"] == 1
    assert tk.completed_rate == pytest.approx(0.2)
    assert tk.stuck_rate == pytest.approx(0.2)
    assert tk.exhausted_rate == pytest.approx(0.2)
    assert tk.failed_rate == pytest.approx(0.2)
    assert tk.cancelled_rate == pytest.approx(0.2)
    assert tk.avg_attempts_per_task == pytest.approx(4 / 5)
    assert tk.avg_steps_per_task == pytest.approx(5 / 5)

    # Artifact efficiency
    art = report.artifacts
    assert art.total_artifacts == 1
    assert art.offloaded_count == 1
    assert art.total_raw_bytes == 12000
    assert art.total_preview_bytes == 2000
    assert art.bytes_saved == 10000
    assert art.savings_ratio == pytest.approx(10000 / 12000)
    assert art.grep_artifact_calls == 1
    assert art.read_artifact_lines_calls == 1
    assert art.total_excavations == 2
    assert art.excavations_per_offload == pytest.approx(2.0)
    assert art.uses_estimated_preview_fallback is False

    # Strategist anchor event on completed task MUST NOT trigger false positive
    cr = report.cold_resume
    assert cr.completed_tasks_reexecuted == 0
    assert cr.reexecuted_task_ids == []
    assert cr.integrity_ok is True

    # Costs by role & phase
    costs = report.costs
    assert costs.total_cost_usd == pytest.approx(3.75)
    assert costs.budget_utilization_ratio == pytest.approx(3.75 / 20.0)
    assert costs.by_role["strategist"] == pytest.approx(2.00)
    assert costs.by_role["worker"] == pytest.approx(1.50)
    assert costs.worker_closing_cost_usd == pytest.approx(0.40)
    assert costs.uses_derived_role_fallback is False
    assert costs.by_phase["recon"] == pytest.approx(0.30)
    assert costs.by_phase["web"] == pytest.approx(0.70)
    assert costs.by_phase["ad"] == pytest.approx(0.50)
    assert costs.by_phase["privesc"] == pytest.approx(0.25)
    assert costs.steps_by_phase["recon"] == 2

    # Clean pivot -> 0% repeated vectors
    assert report.negative_memory.total_failed_attempts == 1
    assert report.negative_memory.repeated_vectors_count == 0
    assert report.negative_memory.repeated_vector_rate == 0.0

    # Export validation
    json_str = analyzer.to_json(report)
    parsed = json.loads(json_str)
    assert parsed["campaign_id"] == cid
    md_str = analyzer.to_markdown(report)
    assert "# Campaign Benchmark Report" in md_str
    assert "Worker" in md_str
    assert "Strategist" in md_str
    assert "ArtifactMiddleware" in md_str


def test_budget_exceeded_campaign_metrics(tmp_path: Path) -> None:
    db_path = tmp_path / "metrics_budget.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Budget Cap Lab",
                objective="Test budget cutoff reporting.",
                target_scope=["10.99.0.20"],
                max_cost_usd=1.00,
                max_steps=50,
            ),
            campaign_id="camp-budget",
        )
        t1 = sm.create_task(
            camp.id,
            make_task_spec(host="10.99.0.20", tool_profile="recon"),
            task_id="t1",
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="start")
        sm.transition_task(
            t1.id,
            TaskStatus.INTERRUPTED,
            reason="budget_exceeded",
            delta_steps=3,
            delta_cost_usd=0.80,
        )
        db.append_task_event(
            camp.id,
            t1.id,
            "budget_exceeded",
            from_status=TaskStatus.INTERRUPTED,
            to_status=TaskStatus.INTERRUPTED,
            reason="max_cost_exceeded",
        )
        db.record_campaign_usage(camp.id, delta_steps=4, delta_cost_usd=1.00)
        db.update_campaign_status(camp.id, CampaignStatus.BUDGET_EXCEEDED)
    finally:
        db.close()

    report = CampaignMetricsAnalyzer(db_path).analyze("camp-budget")
    assert report.campaign_status == "budget_exceeded"
    assert report.tasks.interrupted_rate == pytest.approx(1.0)
    assert report.costs.budget_utilization_ratio == pytest.approx(1.0)
    assert report.cold_resume.interrupted_events_count >= 1
    assert report.cold_resume.integrity_ok is True


def test_cold_resume_integrity_positive_and_negative(tmp_path: Path) -> None:
    db_path = tmp_path / "metrics_resume.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Resume Integrity Lab",
                objective="Verify crash recovery and detect re-execution.",
                target_scope=["10.99.0.30"],
                max_cost_usd=10.0,
                max_steps=50,
            ),
            campaign_id="camp-resume",
        )
        t_ok = sm.create_task(
            camp.id,
            make_task_spec(host="10.99.0.30", tool_profile="recon"),
            task_id="t-ok",
        )
        sm.transition_task(t_ok.id, TaskStatus.RUNNING, reason="start")
        sm.reconcile_interrupted_tasks(camp.id, reason="simulated_crash")
        sm.transition_task(t_ok.id, TaskStatus.RUNNING, reason="resumed")
        db.append_task_event(
            camp.id,
            t_ok.id,
            "worker_started",
            from_status=TaskStatus.INTERRUPTED,
            to_status=TaskStatus.RUNNING,
            payload={"attempt": 2},
        )
        sm.transition_task(
            t_ok.id, TaskStatus.COMPLETED, reason="done", delta_steps=2, delta_cost_usd=0.2
        )
        db.record_campaign_usage(camp.id, delta_steps=2, delta_cost_usd=0.2)
    finally:
        db.close()

    ok_report = CampaignMetricsAnalyzer(db_path).analyze("camp-resume")
    assert ok_report.cold_resume.reconciled_crash_count == 1
    assert ok_report.cold_resume.resumed_tasks_count == 1
    assert ok_report.cold_resume.completed_tasks_reexecuted == 0
    assert ok_report.cold_resume.integrity_ok is True

    # Negative case: inject a worker_started event AFTER t-ok reached completed.
    db2 = OrchestratorDB(db_path)
    try:
        db2.append_task_event(
            "camp-resume",
            "t-ok",
            "worker_started",
            from_status=TaskStatus.COMPLETED,
            to_status=TaskStatus.RUNNING,
            reason="buggy_reexecution",
            payload={"attempt": 3},
        )
    finally:
        db2.close()

    bad_report = CampaignMetricsAnalyzer(db_path).analyze("camp-resume")
    assert bad_report.cold_resume.completed_tasks_reexecuted == 1
    assert bad_report.cold_resume.reexecuted_task_ids == ["t-ok"]
    assert bad_report.cold_resume.integrity_ok is False
    assert any("re-executed" in w.lower() for w in bad_report.health_warnings)


def test_repeated_vector_detection_cross_task_and_non_inflation(tmp_path: Path) -> None:
    db_path = tmp_path / "metrics_repeat.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Negative Memory Lab",
                objective="Detect repeated vectors cross-task.",
                target_scope=["10.99.0.40"],
                max_cost_usd=10.0,
                max_steps=50,
            ),
            campaign_id="camp-repeat",
        )
        t1 = sm.create_task(camp.id, make_task_spec(host="10.99.0.40", tool_profile="web"), task_id="t1")
        t2 = sm.create_task(camp.id, make_task_spec(host="10.99.0.40", tool_profile="web"), task_id="t2")
        t3 = sm.create_task(camp.id, make_task_spec(host="10.99.0.40", tool_profile="web"), task_id="t3")

        # Same-task retries (should NOT inflate cross-task repeats)
        for _ in range(3):
            db.record_failed_attempt(
                camp.id,
                t1.id,
                FailedAttemptRecord(
                    host="10.99.0.40",
                    service="terminal",
                    technique='{"command": "curl http://10.99.0.40/admin"}',
                    reason="404",
                ),
            )

        # Clean pivot in t2 using a different command
        db.append_task_event(
            camp.id,
            t2.id,
            "tool_executed",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.RUNNING,
            payload={
                "tool_name": "terminal",
                "host": "10.99.0.40",
                "technique": '{"command": "curl http://10.99.0.40/api"}',
                "exit_code": 0,
                "step_number": 1,
                "attempt": 1,
            },
        )
        # Helper tool call (must be ignored in denominator)
        db.append_task_event(
            camp.id,
            t2.id,
            "tool_executed",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.RUNNING,
            payload={
                "tool_name": "grep_artifact",
                "host": "10.99.0.40",
                "technique": '{"artifact_id": "art-1", "pattern": "token"}',
                "exit_code": 0,
                "step_number": 2,
                "attempt": 1,
            },
        )

        # Cross-task repeat first verify clean state before adding t3 repeat
        clean_rep = CampaignMetricsAnalyzer(db_path).analyze(camp.id)
        assert clean_rep.negative_memory.repeated_vectors_count == 0
        assert clean_rep.negative_memory.repeated_vector_rate == 0.0

        # Now t3 repeats the exact failed vector from t1 via tool_executed AND failed_attempts
        db.append_task_event(
            camp.id,
            t3.id,
            "tool_executed",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.RUNNING,
            payload={
                "tool_name": "terminal",
                "host": "10.99.0.40",
                "technique": '{"command": "curl   http://10.99.0.40/admin"}',
                "exit_code": 1,
                "step_number": 1,
                "attempt": 1,
            },
        )
        db.record_failed_attempt(
            camp.id,
            t3.id,
            FailedAttemptRecord(
                host="10.99.0.40",
                service="terminal",
                technique='{"command": "curl http://10.99.0.40/admin"}',
                reason="still 404",
            ),
        )
    finally:
        db.close()

    rep = CampaignMetricsAnalyzer(db_path).analyze("camp-repeat")
    assert rep.negative_memory.repeated_vectors_count == 1
    assert rep.negative_memory.repeated_vector_rate == pytest.approx(0.5)
    assert any("repeated vector" in w.lower() for w in rep.health_warnings)


def test_pre_phase6_legacy_db_fallbacks(tmp_path: Path) -> None:
    db_path = tmp_path / "metrics_legacy.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Legacy Campaign",
                objective="Test pre-Phase-6 compatibility.",
                target_scope=["10.99.0.50"],
                max_cost_usd=10.0,
                max_steps=50,
            ),
            campaign_id="camp-legacy",
        )
        t1 = sm.create_task(
            camp.id,
            make_task_spec(host="10.99.0.50", tool_profile="recon"),
            task_id="t1",
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="start")
        sm.transition_task(
            t1.id, TaskStatus.COMPLETED, reason="done", delta_steps=3, delta_cost_usd=1.20
        )
        db.record_artifact(
            ArtifactRecord(
                id="art-old",
                campaign_id=camp.id,
                task_id=t1.id,
                step_number=1,
                tool_name="terminal",
                command_hash=_sha256("nmap -A 10.99.0.50"),
                exit_code=0,
                file_path=f"campaigns/{camp.id}/artifacts/{t1.id}/1_terminal.log",
                byte_size=12000,
                line_count=200,
                sha256=_sha256("legacy-output"),
            )
        )
        db.record_campaign_usage(camp.id, delta_steps=5, delta_cost_usd=2.00)
        db.update_campaign_status(camp.id, CampaignStatus.COMPLETED)
    finally:
        db.close()

    rep = CampaignMetricsAnalyzer(db_path).analyze("camp-legacy")
    assert rep.costs.uses_derived_role_fallback is True
    assert rep.costs.by_role["worker"] == pytest.approx(1.20)
    assert rep.costs.by_role["strategist"] == pytest.approx(0.80)
    assert rep.artifacts.uses_estimated_preview_fallback is True
    assert rep.artifacts.offloaded_count == 1
    assert rep.artifacts.bytes_saved == 8500


def test_readonly_mode_no_wal_and_over_500_events(tmp_path: Path) -> None:
    db_path = tmp_path / "metrics_ro.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="ReadOnly Large Events",
                objective="Verify >500 events without modifying DB.",
                target_scope=["10.99.0.60"],
                max_cost_usd=10.0,
                max_steps=1000,
            ),
            campaign_id="camp-ro",
        )
        t1 = sm.create_task(
            camp.id,
            make_task_spec(host="10.99.0.60", tool_profile="recon"),
            task_id="t1",
        )
        for i in range(650):
            db.append_task_event(
                camp.id,
                t1.id,
                "llm_call",
                from_status=TaskStatus.RUNNING,
                to_status=TaskStatus.RUNNING,
                payload={
                    "role": "worker",
                    "model": "test-model",
                    "prompt_tokens": 100,
                    "completion_tokens": 10,
                    "total_tokens": 110,
                    "cost_usd": 0.001,
                    "step_number": i + 1,
                    "phase": "recon",
                    "attempt": 1,
                    "tokens_estimated": False,
                },
            )
    finally:
        db.close()

    # Record baseline bytes & mtime before read-only analysis (note: SQLite C library
    # creates 0-byte -wal / -shm coordination sidecars when reading a WAL DB in mode=ro).
    wal_path = Path(f"{db_path}-wal")
    before_bytes = db_path.read_bytes()
    before_mtime = db_path.stat().st_mtime_ns

    analyzer = CampaignMetricsAnalyzer(db_path)
    rep = analyzer.analyze("camp-ro")
    assert rep.total_events_analyzed >= 650
    assert rep.worker_tokens.call_count == 650
    assert (not wal_path.exists()) or wal_path.stat().st_size == 0
    assert db_path.read_bytes() == before_bytes
    assert db_path.stat().st_mtime_ns == before_mtime

    # Confirm connection strictly forbids writes (query_only=ON + mode=ro)
    ro_conn = analyzer._connect_readonly()
    try:
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("DELETE FROM campaigns WHERE id = ?", ("camp-ro",))
    finally:
        ro_conn.close()

    # Missing campaign & missing DB fail cleanly
    with pytest.raises(CampaignNotFoundError):
        analyzer.analyze("does-not-exist")
    with pytest.raises(CampaignNotFoundError):
        CampaignMetricsAnalyzer(tmp_path / "missing.db").analyze("camp-ro")


def test_cli_campaign_report_json_md_output_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "cli_report.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Report Test OPENAI_API_KEY=sk-secret1234567890",
                objective="Check redaction Authorization: Bearer supersecrettoken999",
                target_scope=["10.99.0.70"],
                max_cost_usd=10.0,
                max_steps=50,
            ),
            campaign_id="camp-cli-rep",
        )
        t1 = sm.create_task(
            camp.id,
            make_task_spec(host="10.99.0.70", tool_profile="recon"),
            task_id="t1",
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="start")
        sm.transition_task(
            t1.id, TaskStatus.COMPLETED, reason="done", delta_steps=1, delta_cost_usd=0.10
        )
        db.record_campaign_usage(camp.id, delta_steps=1, delta_cost_usd=0.10)
        db.update_campaign_status(camp.id, CampaignStatus.COMPLETED)
    finally:
        db.close()

    # JSON output via narrow stdout (no Rich wrapping or ANSI)
    args_json = _parse_campaign(
        ["campaign", "report", "camp-cli-rep", "--format", "json", "--db", str(db_path)],
        monkeypatch,
    )
    rc_json = handle_campaign_command(args_json)
    assert rc_json == EXIT_OK
    stdout_json = capsys.readouterr().out
    assert "\x1b[" not in stdout_json
    data: dict[str, Any] = json.loads(stdout_json)
    assert data["campaign_id"] == "camp-cli-rep"
    assert "sk-secret1234567890" not in stdout_json
    assert "supersecrettoken999" not in stdout_json

    # JSON output with narrow injected Rich console (no wrapping breaks)
    narrow_console = Console(record=True, width=60, force_terminal=False, no_color=True)
    rc_narrow = handle_campaign_command(args_json, console=narrow_console)
    assert rc_narrow == EXIT_OK
    parsed_narrow = json.loads(narrow_console.export_text())
    assert parsed_narrow["campaign_id"] == "camp-cli-rep"

    # Markdown output + --output file
    out_md = tmp_path / "reports" / "camp.md"
    args_md = _parse_campaign(
        [
            "campaign",
            "report",
            "camp-cli-rep",
            "--format",
            "md",
            "--output",
            str(out_md),
            "--db",
            str(db_path),
        ],
        monkeypatch,
    )
    rc_md = handle_campaign_command(args_md, console=narrow_console)
    assert rc_md == EXIT_OK
    assert out_md.exists()
    md_text = out_md.read_text(encoding="utf-8")
    assert "# Campaign Benchmark Report" in md_text
    assert "sk-secret1234567890" not in md_text
    assert "supersecrettoken999" not in md_text

    # Verify DB remains intact (still readable directly with sqlite3)
    conn = sqlite3.connect(str(db_path))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        conn.close()

    # Missing campaign returns EXIT_INVALID_ARGS
    args_missing = _parse_campaign(
        ["campaign", "report", "no-such-camp", "--db", str(db_path)],
        monkeypatch,
    )
    assert handle_campaign_command(args_missing, console=narrow_console) == EXIT_INVALID_ARGS

    # Missing DB returns EXIT_INVALID_ARGS
    args_no_db = _parse_campaign(
        ["campaign", "report", "camp-cli-rep", "--db", str(tmp_path / "nope.db")],
        monkeypatch,
    )
    assert handle_campaign_command(args_no_db, console=narrow_console) == EXIT_INVALID_ARGS


def test_metrics_edge_cases_and_health_warnings(tmp_path: Path) -> None:
    from orchestrator.metrics import (
        _normalize_vector_text,
        _parse_payload,
        _percentile,
        _redact_text,
        _safe_float,
        _safe_int,
    )

    assert _percentile([], 95.0) == 0.0
    assert _percentile([42], 95.0) == pytest.approx(42.0)
    assert _safe_int(True) == 0
    assert _safe_int(float("nan")) == 0
    assert _safe_float(False) == 0.0
    assert _safe_float(float("inf")) == 0.0
    assert _normalize_vector_text("") == ""
    assert _normalize_vector_text("{broken json") == "{broken json"
    assert _parse_payload("") == {}
    assert _parse_payload("{bad") == {}
    assert _parse_payload("[1, 2]") == {}
    assert _redact_text("abcdef", max_len=3) == "abc"
    assert _redact_text("abcdefghij", max_len=7) == "abcd..."

    # Seed empty campaign + high-token/stuck/unexcavated warning triggers
    db_path = tmp_path / "metrics_warn.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Warnings Lab",
                objective="Trigger every calibration warning.",
                target_scope=["10.99.0.80"],
                max_cost_usd=100.0,
                max_steps=100,
            ),
            campaign_id="camp-warn",
        )
        t1 = sm.create_task(
            camp.id,
            make_task_spec(host="10.99.0.80", tool_profile="recon", max_attempts=3),
            task_id="t1",
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="start")
        sm.transition_task(t1.id, TaskStatus.STUCK, reason="stuck", delta_steps=1, delta_cost_usd=1.0)
        db.append_task_event(
            camp.id,
            t1.id,
            "llm_call",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.RUNNING,
            payload={
                "role": "worker",
                "prompt_tokens": 13000,
                "completion_tokens": 500,
                "total_tokens": 13500,
                "cost_usd": 1.0,
            },
        )
        db.append_task_event(
            camp.id,
            t1.id,
            "llm_call",
            from_status=TaskStatus.STUCK,
            to_status=TaskStatus.STUCK,
            payload={
                "role": "strategist",
                "prompt_tokens": 3800,
                "completion_tokens": 200,
                "total_tokens": 4000,
                "cost_usd": 0.5,
            },
        )
        db.append_task_event(
            camp.id,
            t1.id,
            "artifact_offloaded",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.RUNNING,
            payload={"raw_bytes": 10000, "preview_bytes": 2000, "bytes_saved": 8000},
        )
        db.record_campaign_usage(camp.id, delta_steps=2, delta_cost_usd=1.5)
    finally:
        db.close()

    analyzer = CampaignMetricsAnalyzer(db_path)
    report = analyzer.analyze("camp-warn")
    assert any("stuck task rate" in w.lower() for w in report.health_warnings)
    assert any("worker p95" in w.lower() for w in report.health_warnings)
    assert any("strategist p95" in w.lower() for w in report.health_warnings)
    assert any("never excavated" in w.lower() for w in report.health_warnings)

    md = analyzer.to_markdown(report)
    assert "Calibration & Health Warnings" in md
    assert "stuck task rate" in md.lower()

    with pytest.raises(ValueError):
        analyzer.analyze("   ")

    # Non-orchestrator SQLite DB fails cleanly with CampaignNotFoundError
    empty_db = tmp_path / "empty.sqlite"
    sqlite3.connect(str(empty_db)).close()
    with pytest.raises(CampaignNotFoundError):
        CampaignMetricsAnalyzer(empty_db).analyze("camp-warn")


def test_cli_campaign_report_include_facts_readonly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from pentestagent.store import FactStore

    # Case 1: Populated FactStore + OrchestratorDB with BOTH pre-existing and campaign facts
    db_path = tmp_path / "report_facts.db"
    facts = FactStore(db_path)
    facts.upsert_host("10.50.0.10", os="Windows Server 2022", scope_tag="in_scope")
    facts.upsert_service("10.50.0.10", 445, proto="tcp", service="smb", version="SMBv3")
    facts.upsert_credential(
        username="legacy_user",
        secret_type="password",
        secret_ref_or_redacted="[REDACTED:password]",
        source="old-run",
        valid=False,
    )
    facts.upsert_finding(
        title="Legacy Finding Before Campaign",
        severity="medium",
        target="10.50.0.10",
        status="confirmed",
        verified=True,
        evidence_cmd="old-check 10.50.0.10",
        evidence_output="old-output",
        source_tool="oldtool",
    )

    # Backdate pre-existing records cleanly before campaign.created_at
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("UPDATE hosts SET discovered_at = '2025-01-01T00:00:00+00:00'")
        conn.execute("UPDATE credentials SET discovered_at = '2025-01-01T00:00:00+00:00'")
        conn.execute("UPDATE findings SET created_at = '2025-01-01T00:00:00+00:00'")
        conn.commit()

    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="Facts Report Lab",
                objective="Verify --include-facts output and strict read-only safety.",
                target_scope=["10.50.0.10", "10.50.0.11"],
                max_cost_usd=10.0,
                max_steps=50,
            ),
            campaign_id="camp-facts-rep",
        )
        t1 = sm.create_task(
            camp.id,
            make_task_spec(host="10.50.0.10", tool_profile="recon"),
            task_id="t1",
        )
        sm.transition_task(t1.id, TaskStatus.RUNNING, reason="start")
        sm.transition_task(
            t1.id, TaskStatus.COMPLETED, reason="done", delta_steps=1, delta_cost_usd=0.05
        )
        db.record_campaign_usage(camp.id, delta_steps=1, delta_cost_usd=0.05)
        db.update_campaign_status(camp.id, CampaignStatus.COMPLETED)
    finally:
        db.close()

    # Campaign-scoped facts added AFTER campaign creation:
    # - new finding on PRE-EXISTING host 10.50.0.10 (host + its 445/tcp service MUST appear)
    # - new host/service/cred/finding on 10.50.0.11
    facts.upsert_finding(
        title="SMB Signing Disabled",
        severity="high",
        target="10.50.0.10",
        status="confirmed",
        verified=True,
        evidence_cmd="nxc smb 10.50.0.10",
        evidence_output="signing:False",
        source_tool="netexec",
    )
    facts.upsert_host("10.50.0.11", os="Linux", scope_tag="in_scope")
    facts.upsert_service("10.50.0.11", 80, proto="tcp", service="http", version="nginx")
    facts.upsert_credential(
        username="svc_lab",
        secret_type="password",
        secret_ref_or_redacted="sk-secretfacttoken1234567890",
        source="kerberoast",
        valid=True,
    )
    facts.upsert_finding(
        title="Exposed Admin Panel",
        severity="high",
        target="10.50.0.11",
        status="confirmed",
        verified=True,
        evidence_cmd="curl http://10.50.0.11/admin",
        evidence_output="200 OK",
        source_tool="curl",
    )

    before_bytes = db_path.read_bytes()
    before_mtime = db_path.stat().st_mtime_ns

    # Default --facts-scope campaign (Markdown)
    args_md = _parse_campaign(
        ["campaign", "report", "camp-facts-rep", "--format", "md", "--include-facts", "--db", str(db_path)],
        monkeypatch,
    )
    assert handle_campaign_command(args_md) == EXIT_OK
    md_out = capsys.readouterr().out
    assert "# Campaign Benchmark Report" in md_out
    assert "# FactStore Findings Report" in md_out
    assert "## Verified Findings" in md_out
    assert "## Discovered Hosts & Services" in md_out
    assert "SMB Signing Disabled" in md_out
    assert "Exposed Admin Panel" in md_out
    assert "10.50.0.10" in md_out
    assert "445/tcp" in md_out
    assert "10.50.0.11" in md_out
    assert "svc_lab" in md_out
    assert "Legacy Finding Before Campaign" not in md_out
    assert "legacy_user" not in md_out
    assert "omitted 1 pre-existing finding" in md_out
    assert "sk-secretfacttoken1234567890" not in md_out
    assert db_path.read_bytes() == before_bytes
    assert db_path.stat().st_mtime_ns == before_mtime

    # Explicit --facts-scope campaign (JSON)
    args_json = _parse_campaign(
        [
            "campaign",
            "report",
            "camp-facts-rep",
            "--format",
            "json",
            "--include-facts",
            "--facts-scope",
            "campaign",
            "--db",
            str(db_path),
        ],
        monkeypatch,
    )
    assert handle_campaign_command(args_json) == EXIT_OK
    json_out = capsys.readouterr().out
    parsed = json.loads(json_out)
    assert parsed["campaign_id"] == "camp-facts-rep"
    assert parsed["facts_scope"] == "campaign"
    assert parsed["preexisting_findings_omitted"] == 1
    assert "SMB Signing Disabled" in parsed["facts_markdown"]
    assert "Legacy Finding Before Campaign" not in parsed["facts_markdown"]
    assert "sk-secretfacttoken1234567890" not in json_out
    assert db_path.read_bytes() == before_bytes
    assert db_path.stat().st_mtime_ns == before_mtime

    # Explicit --facts-scope all (Markdown & JSON)
    args_all_md = _parse_campaign(
        [
            "campaign",
            "report",
            "camp-facts-rep",
            "--format",
            "md",
            "--include-facts",
            "--facts-scope",
            "all",
            "--db",
            str(db_path),
        ],
        monkeypatch,
    )
    assert handle_campaign_command(args_all_md) == EXIT_OK
    all_md_out = capsys.readouterr().out
    assert "SMB Signing Disabled" in all_md_out
    assert "Legacy Finding Before Campaign" in all_md_out
    assert "legacy_user" in all_md_out
    assert "omitted" not in all_md_out.lower()
    assert db_path.read_bytes() == before_bytes
    assert db_path.stat().st_mtime_ns == before_mtime

    args_all_json = _parse_campaign(
        [
            "campaign",
            "report",
            "camp-facts-rep",
            "--format",
            "json",
            "--include-facts",
            "--facts-scope",
            "all",
            "--db",
            str(db_path),
        ],
        monkeypatch,
    )
    assert handle_campaign_command(args_all_json) == EXIT_OK
    parsed_all = json.loads(capsys.readouterr().out)
    assert parsed_all["facts_scope"] == "all"
    assert parsed_all["preexisting_findings_omitted"] == 0
    assert "Legacy Finding Before Campaign" in parsed_all["facts_markdown"]
    assert "SMB Signing Disabled" in parsed_all["facts_markdown"]
    assert db_path.read_bytes() == before_bytes
    assert db_path.stat().st_mtime_ns == before_mtime

    # Case 2: All findings are pre-existing (0 campaign facts)
    legacy_only_db = tmp_path / "legacy_only.db"
    legacy_facts = FactStore(legacy_only_db)
    legacy_facts.upsert_finding(
        title="Only Old Finding",
        severity="low",
        target="10.50.0.30",
        verified=True,
        evidence_cmd="old",
        evidence_output="old",
    )
    with sqlite3.connect(str(legacy_only_db)) as conn:
        conn.execute("UPDATE findings SET created_at = '2024-01-01T00:00:00+00:00'")
        conn.commit()
    db_leg = OrchestratorDB(legacy_only_db)
    try:
        db_leg.create_campaign(
            CampaignSpec(
                name="Legacy Only Camp",
                objective="Verify empty campaign facts with omitted note.",
                target_scope=["10.50.0.30"],
                max_cost_usd=5.0,
                max_steps=20,
            ),
            campaign_id="camp-legacy-only",
        )
    finally:
        db_leg.close()
    leg_bytes = legacy_only_db.read_bytes()
    leg_mtime = legacy_only_db.stat().st_mtime_ns
    args_leg_md = _parse_campaign(
        ["campaign", "report", "camp-legacy-only", "--format", "md", "--include-facts", "--db", str(legacy_only_db)],
        monkeypatch,
    )
    assert handle_campaign_command(args_leg_md) == EXIT_OK
    leg_md_out = capsys.readouterr().out
    assert "omitted 1 pre-existing finding" in leg_md_out
    assert "*No facts recorded in FactStore for this campaign.*" in leg_md_out
    assert legacy_only_db.read_bytes() == leg_bytes
    assert legacy_only_db.stat().st_mtime_ns == leg_mtime

    # Case 3: Orchestrator-only DB without FactStore tables
    orch_only_db = tmp_path / "orch_only.db"
    db_only = OrchestratorDB(orch_only_db)
    try:
        db_only.create_campaign(
            CampaignSpec(
                name="Orch Only",
                objective="No fact tables present.",
                target_scope=["10.50.0.20"],
                max_cost_usd=5.0,
                max_steps=20,
            ),
            campaign_id="camp-orch-only",
        )
    finally:
        db_only.close()

    only_bytes = orch_only_db.read_bytes()
    only_mtime = orch_only_db.stat().st_mtime_ns

    args_only_md = _parse_campaign(
        ["campaign", "report", "camp-orch-only", "--format", "md", "--include-facts", "--db", str(orch_only_db)],
        monkeypatch,
    )
    assert handle_campaign_command(args_only_md) == EXIT_OK
    only_md_out = capsys.readouterr().out
    assert "# FactStore Findings Report" in only_md_out
    assert "*No facts recorded in FactStore for this database.*" in only_md_out
    assert orch_only_db.read_bytes() == only_bytes
    assert orch_only_db.stat().st_mtime_ns == only_mtime

    args_only_json = _parse_campaign(
        ["campaign", "report", "camp-orch-only", "--format", "json", "--include-facts", "--db", str(orch_only_db)],
        monkeypatch,
    )
    assert handle_campaign_command(args_only_json) == EXIT_OK
    only_json = json.loads(capsys.readouterr().out)
    assert only_json["campaign_id"] == "camp-orch-only"
    assert only_json["facts_markdown"] == ""
    assert only_json["facts_scope"] == "campaign"
    assert only_json["preexisting_findings_omitted"] == 0
    assert orch_only_db.read_bytes() == only_bytes
    assert orch_only_db.stat().st_mtime_ns == only_mtime


def test_metrics_executed_rates_pending_bloat_and_timeout_insensitive_vectors(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "metrics_v3_pattern.db"
    db = OrchestratorDB(db_path)
    try:
        sm = TaskStateMachine(db)
        camp = db.create_campaign(
            CampaignSpec(
                name="V3 Pattern Lab",
                objective="Verify executed-task rates, pending bloat warning, and repeat normalization.",
                target_scope=["10.99.0.90"],
                max_cost_usd=10.0,
                max_steps=400,
            ),
            campaign_id="camp-v3-pat",
        )
        # 38 pending, 9 completed, 13 failed, 13 stuck, 7 cancelled = 80 total (35 executed)
        for i in range(38):
            sm.create_task(
                camp.id,
                make_task_spec(host="10.99.0.90", tool_profile="enum"),
                task_id=f"p-{i}",
            )
        for i in range(9):
            t = sm.create_task(
                camp.id,
                make_task_spec(host="10.99.0.90", tool_profile="recon"),
                task_id=f"c-{i}",
            )
            sm.transition_task(t.id, TaskStatus.RUNNING, reason="run")
            sm.transition_task(t.id, TaskStatus.COMPLETED, reason="ok", delta_steps=1)
        for i in range(13):
            t = sm.create_task(
                camp.id,
                make_task_spec(host="10.99.0.90", tool_profile="enum"),
                task_id=f"f-{i}",
            )
            sm.transition_task(t.id, TaskStatus.RUNNING, reason="run")
            sm.transition_task(t.id, TaskStatus.FAILED, reason="fail", delta_steps=1)
        for i in range(13):
            t = sm.create_task(
                camp.id,
                make_task_spec(host="10.99.0.90", tool_profile="enum"),
                task_id=f"s-{i}",
            )
            sm.transition_task(t.id, TaskStatus.RUNNING, reason="run")
            sm.transition_task(t.id, TaskStatus.STUCK, reason="stuck", delta_steps=1)
        for i in range(7):
            t = sm.create_task(
                camp.id,
                make_task_spec(host="10.99.0.90", tool_profile="enum"),
                task_id=f"x-{i}",
            )
            sm.transition_task(t.id, TaskStatus.CANCELLED, reason="cancel")

        # Repeated vector ignoring volatile timeout and matching plain command vs JSON
        db.record_failed_attempt(
            camp.id,
            "f-0",
            FailedAttemptRecord(
                host="10.99.0.90",
                service="terminal",
                technique='{"command": "smbclient -L //10.99.0.90 -N", "timeout": 30}',
                reason="exit 2",
            ),
        )
        db.append_task_event(
            camp.id,
            "f-1",
            "tool_executed",
            from_status=TaskStatus.RUNNING,
            to_status=TaskStatus.RUNNING,
            payload={
                "tool_name": "terminal",
                "host": "10.99.0.90",
                "technique": '{"command": "smbclient -L //10.99.0.90 -N", "timeout": 60}',
                "exit_code": 2,
                "step_number": 1,
                "attempt": 1,
            },
        )
    finally:
        db.close()

    analyzer = CampaignMetricsAnalyzer(db_path)
    rep = analyzer.analyze("camp-v3-pat")
    assert rep.tasks.total_tasks == 80
    assert rep.tasks.pending_tasks == 38
    assert rep.tasks.executed_tasks == 35
    assert rep.tasks.executed_completed_rate == pytest.approx(9 / 35)
    assert rep.tasks.executed_stuck_rate == pytest.approx(13 / 35)
    assert rep.tasks.executed_failed_rate == pytest.approx(13 / 35)
    assert rep.negative_memory.repeated_vectors_count == 1
    assert any("stuck task rate" in w.lower() for w in rep.health_warnings)
    assert any("failed task rate" in w.lower() for w in rep.health_warnings)
    assert any("pending" in w.lower() for w in rep.health_warnings)

    md = analyzer.to_markdown(rep)
    assert "| pending | 38 |" in md
    assert "Executed tasks: **35**" in md


