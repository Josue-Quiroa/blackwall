"""Database persistence, WAL, FK, FactStore coexistence, and Windows handle tests."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from orchestrator.contracts import (
    ArtifactRecord,
    CampaignSpec,
    CampaignStatus,
    FailedAttemptRecord,
    TaskPhase,
    TaskStatus,
)
from orchestrator.db import DEFAULT_BUSY_TIMEOUT_MS, SCHEMA_VERSION, OrchestratorDB
from pentestagent.store.sqlite_store import FactStore

from .conftest import make_task_spec

VALID_SHA256 = "b" * 64
VALID_CMD_HASH = "c" * 64


class TestPragmasAndMigrations:
    def test_pragmas_configured_properly(self, orch_db: OrchestratorDB) -> None:
        pragmas = orch_db.get_pragmas()
        assert str(pragmas["journal_mode"]).lower() == "wal"
        assert int(pragmas["foreign_keys"]) == 1
        assert int(pragmas["busy_timeout"]) == DEFAULT_BUSY_TIMEOUT_MS == 5000

    @pytest.mark.parametrize("bad_timeout", [-1, True, "5000"])
    def test_invalid_busy_timeout_rejected(self, tmp_path: Path, bad_timeout: object) -> None:
        with pytest.raises(ValueError, match="busy_timeout_ms"):
            OrchestratorDB(tmp_path / "bad.db", busy_timeout_ms=bad_timeout)  # type: ignore[arg-type]

    def test_migrations_are_idempotent(self, orch_db: OrchestratorDB) -> None:
        orch_db.initialize()
        orch_db.initialize()
        orch_db.initialize()
        assert orch_db.get_schema_version() == SCHEMA_VERSION == 1

        with orch_db.transaction() as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM orchestrator_schema_migrations"
            ).fetchone()[0]
        assert int(count) == 1


class TestFactStoreCoexistence:
    def test_factstore_first_then_orchestrator_preserves_schema_and_data(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "shared_facts.db"
        facts = FactStore(db_path)
        facts.upsert_host("10.10.10.5", os="Linux")
        facts.upsert_service("10.10.10.5", 22, service="ssh")
        facts.upsert_finding(
            "Weak SSH KEX",
            "medium",
            "10.10.10.5",
            verified=True,
            evidence_cmd="ssh -Q kex",
        )

        with OrchestratorDB(db_path) as orch:
            camp = orch.create_campaign(
                CampaignSpec(
                    name="Coexist",
                    objective="Verify coexistence",
                    target_scope=["10.10.10.5"],
                    max_cost_usd=5.0,
                )
            )
            task = orch.insert_task(camp.id, make_task_spec(host="10.10.10.5"))
            orch.record_artifact(
                ArtifactRecord(
                    id="art-coexist",
                    campaign_id=camp.id,
                    task_id=task.id,
                    step_number=1,
                    tool_name="nmap",
                    command_hash=VALID_CMD_HASH,
                    exit_code=0,
                    file_path="loot/nmap.txt",
                    byte_size=128,
                    line_count=5,
                    sha256=VALID_SHA256,
                )
            )
            orch.record_failed_attempt(
                camp.id,
                task.id,
                FailedAttemptRecord(
                    host="10.10.10.5",
                    service="ssh",
                    technique="default-creds",
                    reason="rejected",
                    evidence_artifact_id="art-coexist",
                ),
            )
            orch.append_task_event(camp.id, task.id, "created", to_status=TaskStatus.PENDING)

        facts_after = FactStore(db_path)
        assert facts_after.get_schema_version() == "1"
        assert facts_after.get_summary() == {
            "hosts": 1,
            "services": 1,
            "credentials": 0,
            "findings_total": 1,
            "findings_verified": 1,
            "findings_unverified": 0,
        }

    def test_orchestrator_first_then_factstore_coexists_cleanly(self, tmp_path: Path) -> None:
        db_path = tmp_path / "shared_reverse.db"
        with OrchestratorDB(db_path) as orch:
            camp = orch.create_campaign(
                CampaignSpec(
                    name="Reverse",
                    objective="Init orch first",
                    target_scope=["10.10.10.6"],
                    max_cost_usd=5.0,
                )
            )
            orch.insert_task(camp.id, make_task_spec(host="10.10.10.6"))

        facts = FactStore(db_path)
        facts.upsert_host("10.10.10.6", os="Windows")
        assert facts.get_schema_version() == "1"

        with OrchestratorDB(db_path) as orch2:
            assert orch2.get_schema_version() == 1
            assert len(orch2.list_campaigns()) == 1
            assert len(orch2.list_tasks(camp.id)) == 1


class TestCrudTransactionsAndCascades:
    def test_campaign_crud_and_usage_updates(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
    ) -> None:
        camp = orch_db.create_campaign(sample_campaign_spec, campaign_id="camp-fixed")
        assert camp.id == "camp-fixed"
        assert camp.status is CampaignStatus.RUNNING
        assert orch_db.get_campaign("missing") is None

        fetched = orch_db.get_campaign("camp-fixed")
        assert fetched == camp

        paused = orch_db.update_campaign_status("camp-fixed", CampaignStatus.PAUSED)
        assert paused.status is CampaignStatus.PAUSED
        assert paused.completed_at is None

        used = orch_db.record_campaign_usage("camp-fixed", delta_steps=3, delta_cost_usd=0.45)
        assert used.steps_used == 3
        assert used.cost_used_usd == pytest.approx(0.45)

        completed = orch_db.update_campaign_status("camp-fixed", CampaignStatus.COMPLETED)
        assert completed.status is CampaignStatus.COMPLETED
        assert completed.completed_at is not None

        assert len(orch_db.list_campaigns(status=CampaignStatus.COMPLETED)) == 1
        assert orch_db.list_campaigns(status=CampaignStatus.RUNNING) == []

        assert orch_db.delete_campaign("camp-fixed") is True
        assert orch_db.delete_campaign("camp-fixed") is False

    def test_task_artifact_failed_attempt_and_event_crud(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
    ) -> None:
        camp = orch_db.create_campaign(sample_campaign_spec)
        t1 = orch_db.insert_task(
            camp.id,
            make_task_spec(host="10.10.10.1", phase=TaskPhase.RECON, priority=40),
            task_id="t-1",
        )
        t2 = orch_db.insert_task(
            camp.id,
            make_task_spec(host="10.10.10.2", phase=TaskPhase.WEB, priority=80),
            task_id="t-2",
        )
        assert orch_db.get_task("missing") is None
        assert orch_db.get_task("t-1") == t1

        listed = orch_db.list_tasks(camp.id)
        assert [t.id for t in listed] == ["t-2", "t-1"]
        assert [t.id for t in orch_db.list_tasks(camp.id, host="10.10.10.1")] == ["t-1"]
        assert len(orch_db.list_tasks(camp.id, status=TaskStatus.PENDING)) == 2

        reprioritized = orch_db.update_task_priority("t-1", 95, reason="urgent")
        assert reprioritized.priority == 95
        assert [t.id for t in orch_db.list_tasks(camp.id)] == ["t-1", "t-2"]

        art = orch_db.record_artifact(
            ArtifactRecord(
                id="art-1",
                campaign_id=camp.id,
                task_id=t1.id,
                step_number=2,
                tool_name="nmap",
                command_hash=VALID_CMD_HASH,
                exit_code=0,
                file_path="loot/art-1.txt",
                byte_size=512,
                line_count=20,
                sha256=VALID_SHA256,
            )
        )
        assert orch_db.get_artifact("art-1") == art
        assert orch_db.get_artifact("missing") is None
        assert len(orch_db.list_artifacts(camp.id, task_id=t1.id)) == 1
        assert orch_db.list_artifacts(camp.id, task_id=t2.id) == []

        fa = orch_db.record_failed_attempt(
            camp.id,
            t1.id,
            FailedAttemptRecord(
                host="10.10.10.1",
                service="smb",
                technique="null-session",
                reason="STATUS_ACCESS_DENIED",
                evidence_artifact_id=art.id,
            ),
        )
        assert fa.id is not None
        assert fa.campaign_id == camp.id
        assert fa.task_id == t1.id
        assert len(orch_db.list_failed_attempts(camp.id, host="10.10.10.1")) == 1
        assert len(orch_db.list_failed_attempts(camp.id, task_id=t1.id)) == 1
        assert orch_db.list_failed_attempts(camp.id, host="10.10.10.99") == []

        ev = orch_db.append_task_event(
            camp.id,
            t1.id,
            "note",
            from_status=TaskStatus.PENDING,
            to_status=TaskStatus.PENDING,
            reason="reprioritized",
            payload={"priority": 95},
        )
        assert ev.id is not None
        events = orch_db.list_task_events(camp.id, task_id=t1.id)
        assert [e.event_type for e in events] == ["reprioritized", "note"]
        assert events[0].payload == {"old_priority": 40, "new_priority": 95}
        assert events[1].payload == {"priority": 95}

    def test_transaction_rolls_back_on_error(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
    ) -> None:
        camp = orch_db.create_campaign(sample_campaign_spec)

        with pytest.raises(RuntimeError, match="boom"):
            with orch_db.transaction() as conn:
                orch_db.insert_task(camp.id, make_task_spec(), task_id="t-rollback", conn=conn)
                raise RuntimeError("boom")

        assert orch_db.get_task("t-rollback") is None
        assert orch_db.list_tasks(camp.id) == []

    def test_foreign_key_cascade_and_set_null(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
    ) -> None:
        camp = orch_db.create_campaign(sample_campaign_spec)
        task = orch_db.insert_task(camp.id, make_task_spec(), task_id="t-fk")
        art = orch_db.record_artifact(
            ArtifactRecord(
                id="art-fk",
                campaign_id=camp.id,
                task_id=task.id,
                step_number=0,
                tool_name="curl",
                command_hash=VALID_CMD_HASH,
                exit_code=0,
                file_path="loot/art-fk.txt",
                byte_size=10,
                line_count=1,
                sha256=VALID_SHA256,
            )
        )
        orch_db.record_failed_attempt(
            camp.id,
            task.id,
            FailedAttemptRecord(
                host="10.10.10.10",
                service="http",
                technique="sqli",
                reason="waf blocked",
                evidence_artifact_id=art.id,
            ),
        )
        orch_db.append_task_event(camp.id, task.id, "created", to_status=TaskStatus.PENDING)

        # Deleting artifact sets evidence_artifact_id to NULL without deleting attempt.
        with orch_db.transaction() as conn:
            conn.execute("DELETE FROM artifacts WHERE id = ?", (art.id,))
        attempts = orch_db.list_failed_attempts(camp.id)
        assert len(attempts) == 1
        assert attempts[0].evidence_artifact_id is None

        # Deleting campaign cascades to all dependent tables.
        assert orch_db.delete_campaign(camp.id) is True
        with orch_db.transaction() as conn:
            for table in ("tasks", "artifacts", "failed_attempts", "task_events"):
                if table == "tasks":
                    row = conn.execute("SELECT COUNT(*) FROM tasks").fetchone()
                elif table == "artifacts":
                    row = conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()
                elif table == "failed_attempts":
                    row = conn.execute("SELECT COUNT(*) FROM failed_attempts").fetchone()
                else:
                    row = conn.execute("SELECT COUNT(*) FROM task_events").fetchone()
                assert int(row[0]) == 0


class TestSecurityWindowsAndConcurrency:
    @pytest.mark.parametrize(
        "payload",
        [
            "' OR '1'='1",
            "'; DROP TABLE tasks; --",
            "10.0.0.1' UNION SELECT 1,2,3 --",
        ],
    )
    def test_sqli_payloads_treated_as_literals(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec, payload: str
    ) -> None:
        camp = orch_db.create_campaign(sample_campaign_spec)
        task = orch_db.insert_task(camp.id, make_task_spec(host=payload))
        orch_db.record_failed_attempt(
            camp.id,
            task.id,
            FailedAttemptRecord(
                host=payload,
                service="http",
                technique="test",
                reason=payload,
            ),
        )

        assert len(orch_db.list_tasks(camp.id, host=payload)) == 1
        assert orch_db.list_tasks(camp.id, host="nonexistent") == []
        assert len(orch_db.list_failed_attempts(camp.id, host=payload)) == 1

        conn = sqlite3.connect(str(orch_db.db_path))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        finally:
            conn.close()
        assert {"campaigns", "tasks", "failed_attempts", "artifacts", "task_events"} <= tables

    def test_windows_close_releases_handles_for_immediate_unlink(self, tmp_path: Path) -> None:
        db_path = tmp_path / "ephemeral_orch.db"
        with OrchestratorDB(db_path) as db:
            camp = db.create_campaign(
                CampaignSpec(
                    name="WinClose",
                    objective="Verify clean handle release",
                    target_scope=["127.0.0.1"],
                    max_cost_usd=1.0,
                )
            )
            task = db.insert_task(camp.id, make_task_spec(host="127.0.0.1"))
            _ = db.list_tasks(camp.id)
            _ = db.get_task(task.id)

        with pytest.raises(RuntimeError, match="closed"):
            db.list_campaigns()

        for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            if candidate.exists():
                candidate.unlink()
        assert not db_path.exists()

    def test_multithreaded_concurrent_writes_succeed_without_loss(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
    ) -> None:
        camp = orch_db.create_campaign(sample_campaign_spec)

        def _worker(idx: int) -> None:
            task = orch_db.insert_task(
                camp.id,
                make_task_spec(host=f"10.20.0.{idx}", priority=(idx % 100) + 1),
                task_id=f"t-{idx}",
            )
            orch_db.append_task_event(camp.id, task.id, "created", to_status=TaskStatus.PENDING)
            orch_db.record_failed_attempt(
                camp.id,
                task.id,
                FailedAttemptRecord(
                    host=task.host,
                    service="http",
                    technique="probe",
                    reason="timeout",
                ),
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(1, 25)))

        assert len(orch_db.list_tasks(camp.id)) == 24
        assert len(orch_db.list_task_events(camp.id)) == 24
        assert len(orch_db.list_failed_attempts(camp.id)) == 24

    def test_validation_and_missing_entity_errors(
        self, orch_db: OrchestratorDB, sample_campaign_spec: CampaignSpec
    ) -> None:
        with pytest.raises(ValueError, match="campaign_id"):
            orch_db.create_campaign(sample_campaign_spec, campaign_id="   ")
        with pytest.raises(KeyError, match="Campaign not found"):
            orch_db.update_campaign_status("missing", CampaignStatus.PAUSED)
        with pytest.raises(KeyError, match="Campaign not found"):
            orch_db.record_campaign_usage("missing", delta_steps=1)
        with pytest.raises(ValueError, match="delta_steps"):
            orch_db.record_campaign_usage("missing", delta_steps=-1)
        with pytest.raises(ValueError, match="delta_steps"):
            orch_db.record_campaign_usage("missing", delta_steps=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="delta_cost_usd"):
            orch_db.record_campaign_usage("missing", delta_cost_usd=-0.1)
        with pytest.raises(ValueError, match="delta_cost_usd"):
            orch_db.record_campaign_usage("missing", delta_cost_usd=True)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="limit"):
            orch_db.list_campaigns(limit=0)
        with pytest.raises(ValueError, match="limit"):
            orch_db.list_campaigns(limit=True)  # type: ignore[arg-type]

        camp = orch_db.create_campaign(sample_campaign_spec)
        with pytest.raises(ValueError, match="task_id"):
            orch_db.insert_task(camp.id, make_task_spec(), task_id="  ")
        with pytest.raises(ValueError, match="priority"):
            orch_db.update_task_priority("missing", 0)
        with pytest.raises(KeyError, match="Task not found"):
            orch_db.update_task_priority("missing", 50)
        with pytest.raises(KeyError, match="Task not found"):
            orch_db.update_task_state(
                "missing",
                status=TaskStatus.CANCELLED,
                attempts=0,
                steps_used=0,
                cost_used_usd=0.0,
                result_summary=None,
                last_error=None,
                started_at=None,
                completed_at=None,
            )

        assert orch_db.get_task_campaigns_by_ids([]) == {}
        t = orch_db.insert_task(camp.id, make_task_spec(), task_id="t-owner")
        assert orch_db.get_task_campaigns_by_ids([t.id, "missing"]) == {t.id: camp.id}

    def test_close_is_idempotent_and_wal_checkpoint_error_still_closes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db = OrchestratorDB(tmp_path / "idem.db")
        db.close()
        db.close()  # second call is a safe no-op

        db2 = OrchestratorDB(tmp_path / "chk_err.db")
        real_connect = sqlite3.connect

        class _FailingCheckpointConn:
            def execute(self, sql: str):
                if "wal_checkpoint" in sql:
                    raise sqlite3.OperationalError("simulated checkpoint failure")
                raise AssertionError(f"unexpected SQL: {sql}")

            def close(self) -> None:
                return None

        monkeypatch.setattr(
            sqlite3,
            "connect",
            lambda *args, **kwargs: _FailingCheckpointConn()
            if "chk_err.db" in str(args[0])
            else real_connect(*args, **kwargs),
        )
        db2.close()
        with pytest.raises(RuntimeError, match="closed"):
            db2.list_campaigns()

    def test_persistent_connection_reused_across_operations(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "persistent.db"
        real_connect = sqlite3.connect
        connect_calls = 0

        def _counting_connect(*args: object, **kwargs: object) -> sqlite3.Connection:
            nonlocal connect_calls
            if args and str(db_path) in str(args[0]):
                connect_calls += 1
            return real_connect(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(sqlite3, "connect", _counting_connect)

        db = OrchestratorDB(db_path)
        camp = db.create_campaign(
            CampaignSpec(
                name="Persistent",
                objective="Verify single persistent WAL connection",
                target_scope=["10.30.0.1"],
                max_cost_usd=5.0,
            )
        )
        for i in range(25):
            t = db.insert_task(
                camp.id, make_task_spec(host=f"10.30.0.{i + 1}"), task_id=f"pt-{i}"
            )
            db.append_task_event(camp.id, t.id, "created", to_status=TaskStatus.PENDING)
            db.append_task_event(camp.id, t.id, "note", to_status=TaskStatus.PENDING)
        for _ in range(25):
            _ = db.get_campaign(camp.id)
            _ = db.list_tasks(camp.id)
            _ = db.list_task_events(camp.id)

        assert connect_calls == 1
        db.close()
        assert connect_calls <= 2

        for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            if candidate.exists():
                candidate.unlink()
        assert not db_path.exists()

    def test_multithreaded_writes_and_clean_windows_unlink_after_close(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "mt_unlink.db"
        db = OrchestratorDB(db_path)
        camp = db.create_campaign(
            CampaignSpec(
                name="MT Unlink",
                objective="Verify cross-thread close and Windows unlink",
                target_scope=["10.40.0.1"],
                max_cost_usd=5.0,
            )
        )

        def _worker(idx: int) -> None:
            task = db.insert_task(
                camp.id,
                make_task_spec(host=f"10.40.0.{idx}", priority=(idx % 100) + 1),
                task_id=f"mt-{idx}",
            )
            db.append_task_event(camp.id, task.id, "created", to_status=TaskStatus.PENDING)
            db.record_failed_attempt(
                camp.id,
                task.id,
                FailedAttemptRecord(
                    host=task.host,
                    service="smb",
                    technique="spray",
                    reason="denied",
                ),
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(1, 25)))

        assert len(db.list_tasks(camp.id)) == 24
        assert len(db.list_task_events(camp.id)) == 24
        assert len(db.list_failed_attempts(camp.id)) == 24

        db.close()
        for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            if candidate.exists():
                candidate.unlink()
        assert not db_path.exists()

