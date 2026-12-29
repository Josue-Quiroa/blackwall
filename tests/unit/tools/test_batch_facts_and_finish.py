"""Unit tests for batch record_fact and multi-step finish tool."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from pentestagent.store import FactStore, set_facts_db_path
from pentestagent.tools.facts import record_fact
from pentestagent.tools.finish import PlanStep, StepStatus, TaskPlan, finish


@pytest.fixture(autouse=True)
def isolated_db(tmp_path: Path):
    db = tmp_path / "batch_facts.db"
    set_facts_db_path(db)
    yield db
    set_facts_db_path(None)


class TestBatchRecordFact:
    @pytest.mark.asyncio
    async def test_host_with_services_batch(self, isolated_db: Path):
        out = await record_fact(
            {
                "entity": "host",
                "ip_or_host": "192.168.128.134",
                "os": "Windows Server",
                "services": [
                    {"port": 88, "proto": "tcp", "service": "kerberos-sec"},
                    {"port": 389, "proto": "tcp", "service": "ldap"},
                    {"port": 445, "proto": "tcp", "service": "microsoft-ds"},
                ],
            },
            runtime=None,
        )
        assert "with 3 service(s)" in out
        store = FactStore(isolated_db)
        assert len(store.query_hosts()) == 1
        assert len(store.query_services(host="192.168.128.134")) == 3

    @pytest.mark.asyncio
    async def test_batch_enforces_evidence_and_redacts_credentials(
        self, isolated_db: Path
    ):
        out = await record_fact(
            {
                "entity": "batch",
                "records": [
                    {"entity": "host", "ip_or_host": "10.0.0.5"},
                    {
                        "entity": "credential",
                        "username": "svc_app",
                        "secret_type": "password",
                        "secret_ref_or_redacted": "SuperSecretPass123!",
                        "source": "10.0.0.5",
                    },
                    {
                        "entity": "finding",
                        "title": "Unbacked Claim",
                        "severity": "high",
                        "target": "10.0.0.5",
                        "verified": True,
                    },
                    {
                        "entity": "finding",
                        "title": "Verified Banner",
                        "severity": "info",
                        "target": "10.0.0.5",
                        "verified": True,
                        "evidence_cmd": "nmap -sV 10.0.0.5",
                    },
                ],
            },
            runtime=None,
        )
        assert "3 recorded, 1 error(s)" in out
        assert "SuperSecretPass123!" not in out
        store = FactStore(isolated_db)
        creds = store.query_credentials()
        assert len(creds) == 1
        assert creds[0].secret_ref_or_redacted == "[REDACTED:password]"
        findings = store.query_findings()
        assert len(findings) == 1
        assert findings[0].verified is True


class TestMultiStepFinish:
    @pytest.mark.asyncio
    async def test_complete_all_marks_all_pending_steps_in_one_call(self):
        plan = TaskPlan(
            steps=[
                PlanStep(id=1, description="Scan"),
                PlanStep(id=2, description="Record"),
                PlanStep(id=3, description="Summarize"),
            ]
        )
        rt = SimpleNamespace(plan=plan)

        res = await finish(
            {"action": "complete", "complete_all": True, "result": "All done"}, rt
        )
        assert "All steps complete" in res
        assert plan.is_complete() is True
        assert all(s.status == StepStatus.COMPLETE for s in plan.steps)

    @pytest.mark.asyncio
    async def test_step_ids_subset_and_legacy_single_step(self):
        plan = TaskPlan(
            steps=[
                PlanStep(id=1, description="One"),
                PlanStep(id=2, description="Two"),
                PlanStep(id=3, description="Three"),
            ]
        )
        rt = SimpleNamespace(plan=plan)

        r1 = await finish(
            {"action": "complete", "step_ids": [1, 2], "result": "Done 1-2"}, rt
        )
        assert "Steps 1, 2 complete" in r1
        assert "Next: Step 3" in r1
        assert plan.is_complete() is False

        r2 = await finish(
            {"action": "complete", "step_id": 3, "result": "Done 3"}, rt
        )
        assert "Step 3 complete" in r2
        assert "All steps complete" in r2
        assert plan.is_complete() is True
