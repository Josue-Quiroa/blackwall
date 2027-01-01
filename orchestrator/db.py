"""Transactional SQLite WAL repository for the Blackwall orchestrator.

Coexists non-destructively with ``pentestagent.store.sqlite_store.FactStore`` by
tracking migrations in its own ``orchestrator_schema_migrations`` table without
modifying ``schema_meta`` or existing fact tables.
"""

from __future__ import annotations

import json
import logging
import math
import sqlite3
import threading
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from .contracts import (
    ArtifactRecord,
    CampaignRecord,
    CampaignSpec,
    CampaignStatus,
    FailedAttemptRecord,
    TaskCreateSpec,
    TaskEventRecord,
    TaskPhase,
    TaskRecord,
    TaskStatus,
)

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
DEFAULT_BUSY_TIMEOUT_MS = 5000
_WRITE_MAX_RETRIES = 12
_TERMINAL_CAMPAIGN_STATUSES = frozenset(
    {CampaignStatus.COMPLETED, CampaignStatus.BUDGET_EXCEEDED, CampaignStatus.FAILED}
)

_MIGRATION_V1_NAME = "init_orchestrator_blackboard"
_MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS orchestrator_schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS campaigns (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        objective TEXT NOT NULL,
        target_scope_json TEXT NOT NULL,
        status TEXT NOT NULL CHECK(
            status IN ('running', 'paused', 'completed', 'budget_exceeded', 'failed')
        ),
        max_cost_usd REAL NOT NULL CHECK(max_cost_usd > 0),
        cost_used_usd REAL NOT NULL DEFAULT 0.0 CHECK(cost_used_usd >= 0),
        max_steps INTEGER NOT NULL CHECK(max_steps >= 1 AND max_steps <= 10000),
        steps_used INTEGER NOT NULL DEFAULT 0 CHECK(steps_used >= 0),
        metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        id TEXT PRIMARY KEY,
        campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        host TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(
            phase IN ('recon', 'enum', 'web', 'ad', 'exploit', 'privesc', 'lateral', 'verify')
        ),
        tool_profile TEXT NOT NULL,
        objective TEXT NOT NULL,
        acceptance_criteria_json TEXT NOT NULL,
        depends_on_json TEXT NOT NULL DEFAULT '[]',
        priority INTEGER NOT NULL CHECK(priority >= 1 AND priority <= 100),
        status TEXT NOT NULL CHECK(
            status IN (
                'pending', 'running', 'completed', 'failed',
                'stuck', 'exhausted', 'interrupted', 'cancelled'
            )
        ),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
        max_attempts INTEGER NOT NULL DEFAULT 3 CHECK(max_attempts >= 1 AND max_attempts <= 10),
        max_steps INTEGER NOT NULL CHECK(max_steps >= 5 AND max_steps <= 60),
        steps_used INTEGER NOT NULL DEFAULT 0 CHECK(steps_used >= 0),
        max_cost_usd REAL NOT NULL CHECK(max_cost_usd > 0),
        cost_used_usd REAL NOT NULL DEFAULT 0.0 CHECK(cost_used_usd >= 0),
        result_summary TEXT,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS artifacts (
        id TEXT PRIMARY KEY,
        campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        step_number INTEGER NOT NULL CHECK(step_number >= 0),
        tool_name TEXT NOT NULL,
        command_hash TEXT NOT NULL,
        exit_code INTEGER NOT NULL,
        file_path TEXT NOT NULL,
        byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
        line_count INTEGER NOT NULL CHECK(line_count >= 0),
        sha256 TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS failed_attempts (
        id TEXT PRIMARY KEY,
        campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        host TEXT NOT NULL,
        service TEXT NOT NULL,
        technique TEXT NOT NULL,
        reason TEXT NOT NULL,
        evidence_artifact_id TEXT REFERENCES artifacts(id) ON DELETE SET NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS task_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        campaign_id TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
        task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        from_status TEXT,
        to_status TEXT,
        reason TEXT,
        payload_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_tasks_campaign_status_prio
    ON tasks(campaign_id, status, priority DESC, created_at ASC, id ASC)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_failed_attempts_campaign_host
    ON failed_attempts(campaign_id, host)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_artifacts_campaign_task
    ON artifacts(campaign_id, task_id)
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_task_events_task_id
    ON task_events(task_id, id ASC)
    """,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


def _clamp_limit(limit: int, *, maximum: int = 500) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    return min(limit, maximum)


def _require_non_neg_int(value: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer")
    return value


def _require_non_neg_float(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative finite number")
    result = float(value)
    if not math.isfinite(result) or result < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number")
    return result


def _row_to_campaign(row: sqlite3.Row) -> CampaignRecord:
    return CampaignRecord(
        id=str(row["id"]),
        name=str(row["name"]),
        objective=str(row["objective"]),
        target_scope=json.loads(str(row["target_scope_json"])),
        status=CampaignStatus(str(row["status"])),
        max_cost_usd=float(row["max_cost_usd"]),
        cost_used_usd=float(row["cost_used_usd"]),
        max_steps=int(row["max_steps"]),
        steps_used=int(row["steps_used"]),
        metadata=json.loads(str(row["metadata_json"])),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        completed_at=None if row["completed_at"] is None else str(row["completed_at"]),
    )


def _row_to_task(row: sqlite3.Row) -> TaskRecord:
    return TaskRecord(
        id=str(row["id"]),
        campaign_id=str(row["campaign_id"]),
        host=str(row["host"]),
        phase=TaskPhase(str(row["phase"])),
        tool_profile=str(row["tool_profile"]),
        objective=str(row["objective"]),
        acceptance_criteria=json.loads(str(row["acceptance_criteria_json"])),
        depends_on=json.loads(str(row["depends_on_json"])),
        priority=int(row["priority"]),
        status=TaskStatus(str(row["status"])),
        attempts=int(row["attempts"]),
        max_attempts=int(row["max_attempts"]),
        max_steps=int(row["max_steps"]),
        steps_used=int(row["steps_used"]),
        max_cost_usd=float(row["max_cost_usd"]),
        cost_used_usd=float(row["cost_used_usd"]),
        result_summary=None
        if row["result_summary"] is None
        else str(row["result_summary"]),
        last_error=None if row["last_error"] is None else str(row["last_error"]),
        created_at=str(row["created_at"]),
        updated_at=str(row["updated_at"]),
        started_at=None if row["started_at"] is None else str(row["started_at"]),
        completed_at=None if row["completed_at"] is None else str(row["completed_at"]),
    )


def _row_to_artifact(row: sqlite3.Row) -> ArtifactRecord:
    return ArtifactRecord(
        id=str(row["id"]),
        campaign_id=str(row["campaign_id"]),
        task_id=str(row["task_id"]),
        step_number=int(row["step_number"]),
        tool_name=str(row["tool_name"]),
        command_hash=str(row["command_hash"]),
        exit_code=int(row["exit_code"]),
        file_path=str(row["file_path"]),
        byte_size=int(row["byte_size"]),
        line_count=int(row["line_count"]),
        sha256=str(row["sha256"]),
        created_at=str(row["created_at"]),
    )


def _row_to_failed_attempt(row: sqlite3.Row) -> FailedAttemptRecord:
    return FailedAttemptRecord(
        id=str(row["id"]),
        campaign_id=str(row["campaign_id"]),
        task_id=str(row["task_id"]),
        host=str(row["host"]),
        service=str(row["service"]),
        technique=str(row["technique"]),
        reason=str(row["reason"]),
        evidence_artifact_id=(
            None
            if row["evidence_artifact_id"] is None
            else str(row["evidence_artifact_id"])
        ),
        created_at=str(row["created_at"]),
    )


def _row_to_task_event(row: sqlite3.Row) -> TaskEventRecord:
    return TaskEventRecord(
        id=int(row["id"]),
        campaign_id=str(row["campaign_id"]),
        task_id=str(row["task_id"]),
        event_type=str(row["event_type"]),
        from_status=None
        if row["from_status"] is None
        else TaskStatus(str(row["from_status"])),
        to_status=None
        if row["to_status"] is None
        else TaskStatus(str(row["to_status"])),
        reason=None if row["reason"] is None else str(row["reason"]),
        payload=json.loads(str(row["payload_json"])),
        created_at=str(row["created_at"]),
    )


class OrchestratorDB:
    """Thread-safe SQLite WAL repository with deterministic connection closing."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    ) -> None:
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int):
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        if busy_timeout_ms < 0:
            raise ValueError("busy_timeout_ms must be a non-negative integer")
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms
        self._lock = threading.RLock()
        self._conn: Optional[sqlite3.Connection] = None
        self._closed = False
        self.initialize()

    def __enter__(self) -> OrchestratorDB:
        self._ensure_open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("OrchestratorDB is closed")

    def close(self) -> None:
        """Close persistent connection, checkpoint WAL, and mark repository closed."""
        with self._lock:
            if self._closed:
                return
            conn = self._conn
            self._conn = None
            self._closed = True
            if conn is not None:
                try:
                    conn.close()
                except sqlite3.Error as exc:
                    logger.warning(
                        "Closing SQLite connection failed for %s: %s",
                        self.db_path,
                        exc,
                    )
            try:
                if self.db_path.exists():
                    timeout_sec = max(1.0, self.busy_timeout_ms / 1000.0)
                    chk_conn = sqlite3.connect(
                        str(self.db_path),
                        timeout=timeout_sec,
                        isolation_level=None,
                    )
                    try:
                        chk_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    finally:
                        chk_conn.close()
            except sqlite3.Error as exc:
                logger.warning(
                    "WAL checkpoint during close failed for %s: %s",
                    self.db_path,
                    exc,
                )

    def _get_or_open_connection(self) -> sqlite3.Connection:
        self._ensure_open()
        if self._conn is not None:
            return self._conn
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        timeout_sec = max(1.0, self.busy_timeout_ms / 1000.0)
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=timeout_sec,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            # Apply busy_timeout before switching journal_mode so concurrent
            # initializers wait gracefully instead of failing immediately.
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            current_jm = conn.execute("PRAGMA journal_mode").fetchone()
            if current_jm is None or str(current_jm[0]).lower() != "wal":
                for attempt in range(_WRITE_MAX_RETRIES):
                    try:
                        conn.execute("PRAGMA journal_mode=WAL")
                        break
                    except sqlite3.OperationalError as exc:
                        msg = str(exc).lower()
                        if (
                            ("locked" not in msg and "busy" not in msg)
                            or attempt + 1 >= _WRITE_MAX_RETRIES
                        ):
                            raise
                        time.sleep(0.02 * min(attempt + 1, 10))
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA synchronous=NORMAL")
        except BaseException:
            conn.close()
            raise
        self._conn = conn
        return conn

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            yield self._get_or_open_connection()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run an immediate write transaction with retry on transient SQLite locks."""
        with self._connect() as conn:
            last_exc: Optional[sqlite3.OperationalError] = None
            for attempt in range(_WRITE_MAX_RETRIES):
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    break
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if "locked" not in msg and "busy" not in msg:
                        raise
                    last_exc = exc
                    if attempt + 1 >= _WRITE_MAX_RETRIES:
                        raise
                    time.sleep(0.02 * min(attempt + 1, 10))
            else:
                if last_exc is not None:
                    raise last_exc
            try:
                yield conn
            except BaseException:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error as rollback_exc:
                    logger.warning("SQLite rollback failed: %s", rollback_exc)
                raise
            else:
                for attempt in range(_WRITE_MAX_RETRIES):
                    try:
                        conn.execute("COMMIT")
                        break
                    except sqlite3.OperationalError as exc:
                        msg = str(exc).lower()
                        if (
                            ("locked" not in msg and "busy" not in msg)
                            or attempt + 1 >= _WRITE_MAX_RETRIES
                        ):
                            raise
                        time.sleep(0.02 * min(attempt + 1, 10))

    @contextmanager
    def _use_conn(
        self, conn: Optional[sqlite3.Connection], *, write: bool = False
    ) -> Iterator[sqlite3.Connection]:
        if conn is not None:
            self._ensure_open()
            yield conn
            return
        if write:
            with self.transaction() as tx_conn:
                yield tx_conn
            return
        with self._connect() as read_conn:
            yield read_conn

    def initialize(self) -> None:
        """Apply idempotent schema migrations without altering FactStore tables."""
        now = _utc_now_iso()
        with self.transaction() as conn:
            for statement in _MIGRATION_V1_STATEMENTS:
                conn.execute(statement)
            conn.execute(
                """
                INSERT OR IGNORE INTO orchestrator_schema_migrations (version, name, applied_at)
                VALUES (?, ?, ?)
                """,
                (SCHEMA_VERSION, _MIGRATION_V1_NAME, now),
            )

    def get_schema_version(self) -> int:
        """Return the highest applied orchestrator migration version."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM orchestrator_schema_migrations"
            ).fetchone()
            return int(row["version"]) if row is not None else 0

    def get_pragmas(self) -> dict[str, Any]:
        """Return active SQLite WAL, foreign key, and busy_timeout pragma settings."""
        with self._connect() as conn:
            jm = conn.execute("PRAGMA journal_mode").fetchone()
            fk = conn.execute("PRAGMA foreign_keys").fetchone()
            bt = conn.execute("PRAGMA busy_timeout").fetchone()
            return {
                "journal_mode": str(jm[0]) if jm is not None else "",
                "foreign_keys": int(fk[0]) if fk is not None else 0,
                "busy_timeout": int(bt[0]) if bt is not None else 0,
            }

    # ------------------------------------------------------------------
    # Campaigns
    # ------------------------------------------------------------------

    def create_campaign(
        self,
        spec: CampaignSpec,
        *,
        campaign_id: Optional[str] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> CampaignRecord:
        """Create and persist a new campaign in ``running`` status."""
        cid = campaign_id if campaign_id is not None else _new_id("camp")
        if not cid.strip():
            raise ValueError("campaign_id must not be empty or whitespace-only")
        now = _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            active_conn.execute(
                """
                INSERT INTO campaigns (
                    id, name, objective, target_scope_json, status,
                    max_cost_usd, cost_used_usd, max_steps, steps_used,
                    metadata_json, created_at, updated_at, completed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 0.0, ?, 0, ?, ?, ?, NULL)
                """,
                (
                    cid,
                    spec.name,
                    spec.objective,
                    json.dumps(spec.target_scope),
                    CampaignStatus.RUNNING.value,
                    spec.max_cost_usd,
                    spec.max_steps,
                    json.dumps(spec.metadata),
                    now,
                    now,
                ),
            )
            record = self.get_campaign(cid, conn=active_conn)
            if record is None:
                raise RuntimeError(f"Inserted campaign {cid!r} could not be retrieved")
            return record

    def get_campaign(
        self,
        campaign_id: str,
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[CampaignRecord]:
        """Return a campaign by ID or ``None`` if absent."""
        with self._use_conn(conn, write=False) as active_conn:
            row = active_conn.execute(
                """
                SELECT id, name, objective, target_scope_json, status,
                       max_cost_usd, cost_used_usd, max_steps, steps_used,
                       metadata_json, created_at, updated_at, completed_at
                FROM campaigns
                WHERE id = ?
                """,
                (campaign_id,),
            ).fetchone()
            return None if row is None else _row_to_campaign(row)

    def list_campaigns(
        self,
        *,
        status: Optional[CampaignStatus] = None,
        limit: int = 100,
    ) -> list[CampaignRecord]:
        """List campaigns ordered by creation time ascending."""
        sql_limit = _clamp_limit(limit, maximum=10000)
        status_val = status.value if status is not None else None
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, name, objective, target_scope_json, status,
                       max_cost_usd, cost_used_usd, max_steps, steps_used,
                       metadata_json, created_at, updated_at, completed_at
                FROM campaigns
                WHERE (? IS NULL OR status = ?)
                ORDER BY created_at ASC, id ASC
                LIMIT ?
                """,
                (status_val, status_val, sql_limit),
            ).fetchall()
            return [_row_to_campaign(r) for r in rows]

    def update_campaign_status(
        self,
        campaign_id: str,
        status: CampaignStatus,
    ) -> CampaignRecord:
        """Update campaign status and set ``completed_at`` for terminal statuses."""
        now = _utc_now_iso()
        completed_at = now if status in _TERMINAL_CAMPAIGN_STATUSES else None
        with self.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE campaigns
                SET status = ?, updated_at = ?, completed_at = ?
                WHERE id = ?
                """,
                (status.value, now, completed_at, campaign_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Campaign not found: {campaign_id!r}")
            record = self.get_campaign(campaign_id, conn=conn)
            if record is None:
                raise RuntimeError(f"Updated campaign {campaign_id!r} missing")
            return record

    def record_campaign_usage(
        self,
        campaign_id: str,
        *,
        delta_steps: int = 0,
        delta_cost_usd: float = 0.0,
        conn: Optional[sqlite3.Connection] = None,
    ) -> CampaignRecord:
        """Atomically increment cumulative steps and USD cost for a campaign."""
        steps = _require_non_neg_int(delta_steps, "delta_steps")
        cost = _require_non_neg_float(delta_cost_usd, "delta_cost_usd")
        now = _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            cur = active_conn.execute(
                """
                UPDATE campaigns
                SET steps_used = steps_used + ?,
                    cost_used_usd = cost_used_usd + ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (steps, cost, now, campaign_id),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Campaign not found: {campaign_id!r}")
            record = self.get_campaign(campaign_id, conn=active_conn)
            if record is None:
                raise RuntimeError(f"Updated campaign {campaign_id!r} missing")
            return record

    def delete_campaign(self, campaign_id: str) -> bool:
        """Delete a campaign and cascade-delete dependent rows."""
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM campaigns WHERE id = ?",
                (campaign_id,),
            )
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Tasks
    # ------------------------------------------------------------------

    def insert_task(
        self,
        campaign_id: str,
        spec: TaskCreateSpec,
        *,
        task_id: Optional[str] = None,
        status: TaskStatus = TaskStatus.PENDING,
        conn: Optional[sqlite3.Connection] = None,
    ) -> TaskRecord:
        """Insert a task row directly. Prefer ``TaskStateMachine.create_tasks`` for DAG checks."""
        tid = task_id if task_id is not None else _new_id("task")
        if not tid.strip():
            raise ValueError("task_id must not be empty or whitespace-only")
        now = _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            active_conn.execute(
                """
                INSERT INTO tasks (
                    id, campaign_id, host, phase, tool_profile, objective,
                    acceptance_criteria_json, depends_on_json, priority, status,
                    attempts, max_attempts, max_steps, steps_used,
                    max_cost_usd, cost_used_usd, result_summary, last_error,
                    created_at, updated_at, started_at, completed_at
                )
                VALUES (
                    ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    0, ?, ?, 0,
                    ?, 0.0, NULL, NULL,
                    ?, ?, NULL, NULL
                )
                """,
                (
                    tid,
                    campaign_id,
                    spec.host,
                    spec.phase.value,
                    spec.tool_profile,
                    spec.objective,
                    json.dumps(spec.acceptance_criteria),
                    json.dumps(spec.depends_on),
                    spec.priority,
                    status.value,
                    spec.max_attempts,
                    spec.max_steps,
                    spec.max_cost_usd,
                    now,
                    now,
                ),
            )
            record = self.get_task(tid, conn=active_conn)
            if record is None:
                raise RuntimeError(f"Inserted task {tid!r} could not be retrieved")
            return record

    def get_task(
        self,
        task_id: str,
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[TaskRecord]:
        """Return a task by ID or ``None`` if absent."""
        with self._use_conn(conn, write=False) as active_conn:
            row = active_conn.execute(
                """
                SELECT id, campaign_id, host, phase, tool_profile, objective,
                       acceptance_criteria_json, depends_on_json, priority, status,
                       attempts, max_attempts, max_steps, steps_used,
                       max_cost_usd, cost_used_usd, result_summary, last_error,
                       created_at, updated_at, started_at, completed_at
                FROM tasks
                WHERE id = ?
                """,
                (task_id,),
            ).fetchone()
            return None if row is None else _row_to_task(row)

    def list_tasks(
        self,
        campaign_id: str,
        *,
        status: Optional[TaskStatus] = None,
        host: Optional[str] = None,
        limit: int = 500,
        conn: Optional[sqlite3.Connection] = None,
    ) -> list[TaskRecord]:
        """List tasks for a campaign ordered by ``priority DESC, created_at ASC, id ASC``."""
        sql_limit = _clamp_limit(limit, maximum=10000)
        status_val = status.value if status is not None else None
        with self._use_conn(conn, write=False) as active_conn:
            rows = active_conn.execute(
                """
                SELECT id, campaign_id, host, phase, tool_profile, objective,
                       acceptance_criteria_json, depends_on_json, priority, status,
                       attempts, max_attempts, max_steps, steps_used,
                       max_cost_usd, cost_used_usd, result_summary, last_error,
                       created_at, updated_at, started_at, completed_at
                FROM tasks
                WHERE campaign_id = ?
                  AND (? IS NULL OR status = ?)
                  AND (? IS NULL OR host = ?)
                ORDER BY priority DESC, created_at ASC, id ASC
                LIMIT ?
                """,
                (campaign_id, status_val, status_val, host, host, sql_limit),
            ).fetchall()
            return [_row_to_task(r) for r in rows]

    def get_task_campaigns_by_ids(
        self,
        task_ids: list[str],
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> dict[str, str]:
        """Map existing task IDs to their owning ``campaign_id``."""
        if not task_ids:
            return {}
        unique_ids = list(dict.fromkeys(task_ids))
        result: dict[str, str] = {}
        with self._use_conn(conn, write=False) as active_conn:
            for tid in unique_ids:
                row = active_conn.execute(
                    "SELECT id, campaign_id FROM tasks WHERE id = ?",
                    (tid,),
                ).fetchone()
                if row is not None:
                    result[str(row["id"])] = str(row["campaign_id"])
        return result

    def update_task_priority(
        self,
        task_id: str,
        priority: int,
        *,
        reason: Optional[str] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> TaskRecord:
        """Update task priority (1..100) and append an audit event."""
        if isinstance(priority, bool) or not isinstance(priority, int) or not (1 <= priority <= 100):
            raise ValueError("priority must be an integer between 1 and 100")
        now = _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            existing = self.get_task(task_id, conn=active_conn)
            if existing is None:
                raise KeyError(f"Task not found: {task_id!r}")
            active_conn.execute(
                """
                UPDATE tasks
                SET priority = ?, updated_at = ?
                WHERE id = ?
                """,
                (priority, now, task_id),
            )
            self.append_task_event(
                existing.campaign_id,
                task_id,
                "reprioritized",
                from_status=existing.status,
                to_status=existing.status,
                reason=reason,
                payload={"old_priority": existing.priority, "new_priority": priority},
                conn=active_conn,
            )
            updated = self.get_task(task_id, conn=active_conn)
            if updated is None:
                raise RuntimeError(f"Updated task {task_id!r} missing")
            return updated

    def update_task_state(
        self,
        task_id: str,
        *,
        status: TaskStatus,
        attempts: int,
        steps_used: int,
        cost_used_usd: float,
        result_summary: Optional[str],
        last_error: Optional[str],
        started_at: Optional[str],
        completed_at: Optional[str],
        updated_at: Optional[str] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> TaskRecord:
        """Persist validated state-machine fields for a task."""
        now = updated_at if updated_at is not None else _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            cur = active_conn.execute(
                """
                UPDATE tasks
                SET status = ?,
                    attempts = ?,
                    steps_used = ?,
                    cost_used_usd = ?,
                    result_summary = ?,
                    last_error = ?,
                    started_at = ?,
                    completed_at = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    status.value,
                    attempts,
                    steps_used,
                    cost_used_usd,
                    result_summary,
                    last_error,
                    started_at,
                    completed_at,
                    now,
                    task_id,
                ),
            )
            if cur.rowcount == 0:
                raise KeyError(f"Task not found: {task_id!r}")
            updated = self.get_task(task_id, conn=active_conn)
            if updated is None:
                raise RuntimeError(f"Updated task {task_id!r} missing")
            return updated

    # ------------------------------------------------------------------
    # Artifacts
    # ------------------------------------------------------------------

    def record_artifact(
        self,
        artifact: ArtifactRecord,
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> ArtifactRecord:
        """Insert an artifact metadata row."""
        created_at = artifact.created_at if artifact.created_at is not None else _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            active_conn.execute(
                """
                INSERT INTO artifacts (
                    id, campaign_id, task_id, step_number, tool_name,
                    command_hash, exit_code, file_path, byte_size,
                    line_count, sha256, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    artifact.id,
                    artifact.campaign_id,
                    artifact.task_id,
                    artifact.step_number,
                    artifact.tool_name,
                    artifact.command_hash,
                    artifact.exit_code,
                    artifact.file_path,
                    artifact.byte_size,
                    artifact.line_count,
                    artifact.sha256,
                    created_at,
                ),
            )
            record = self.get_artifact(artifact.id, conn=active_conn)
            if record is None:
                raise RuntimeError(f"Inserted artifact {artifact.id!r} missing")
            return record

    def get_artifact(
        self,
        artifact_id: str,
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[ArtifactRecord]:
        """Return an artifact metadata record by ID or ``None``."""
        with self._use_conn(conn, write=False) as active_conn:
            row = active_conn.execute(
                """
                SELECT id, campaign_id, task_id, step_number, tool_name,
                       command_hash, exit_code, file_path, byte_size,
                       line_count, sha256, created_at
                FROM artifacts
                WHERE id = ?
                """,
                (artifact_id,),
            ).fetchone()
            return None if row is None else _row_to_artifact(row)

    def list_artifacts(
        self,
        campaign_id: str,
        *,
        task_id: Optional[str] = None,
        limit: int = 500,
    ) -> list[ArtifactRecord]:
        """List artifacts for a campaign, optionally filtered by task ID."""
        sql_limit = _clamp_limit(limit)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, campaign_id, task_id, step_number, tool_name,
                       command_hash, exit_code, file_path, byte_size,
                       line_count, sha256, created_at
                FROM artifacts
                WHERE campaign_id = ?
                  AND (? IS NULL OR task_id = ?)
                ORDER BY step_number ASC, created_at ASC, id ASC
                LIMIT ?
                """,
                (campaign_id, task_id, task_id, sql_limit),
            ).fetchall()
            return [_row_to_artifact(r) for r in rows]

    # ------------------------------------------------------------------
    # Failed attempts (negative knowledge)
    # ------------------------------------------------------------------

    def record_failed_attempt(
        self,
        campaign_id: str,
        task_id: str,
        attempt: FailedAttemptRecord,
        *,
        conn: Optional[sqlite3.Connection] = None,
    ) -> FailedAttemptRecord:
        """Persist a failed attempt linked to a campaign and task."""
        fid = attempt.id if attempt.id is not None else _new_id("fail")
        created_at = attempt.created_at if attempt.created_at is not None else _utc_now_iso()
        with self._use_conn(conn, write=True) as active_conn:
            active_conn.execute(
                """
                INSERT INTO failed_attempts (
                    id, campaign_id, task_id, host, service,
                    technique, reason, evidence_artifact_id, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fid,
                    campaign_id,
                    task_id,
                    attempt.host,
                    attempt.service,
                    attempt.technique,
                    attempt.reason,
                    attempt.evidence_artifact_id,
                    created_at,
                ),
            )
            row = active_conn.execute(
                """
                SELECT id, campaign_id, task_id, host, service,
                       technique, reason, evidence_artifact_id, created_at
                FROM failed_attempts
                WHERE id = ?
                """,
                (fid,),
            ).fetchone()
            if row is None:
                raise RuntimeError(f"Inserted failed attempt {fid!r} missing")
            return _row_to_failed_attempt(row)

    def list_failed_attempts(
        self,
        campaign_id: str,
        *,
        host: Optional[str] = None,
        task_id: Optional[str] = None,
        limit: int = 500,
    ) -> list[FailedAttemptRecord]:
        """List failed attempts for a campaign with optional host/task filters."""
        sql_limit = _clamp_limit(limit)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, campaign_id, task_id, host, service,
                       technique, reason, evidence_artifact_id, created_at
                FROM failed_attempts
                WHERE campaign_id = ?
                  AND (? IS NULL OR host = ?)
                  AND (? IS NULL OR task_id = ?)
                ORDER BY created_at ASC, id ASC
                LIMIT ?
                """,
                (campaign_id, host, host, task_id, task_id, sql_limit),
            ).fetchall()
            return [_row_to_failed_attempt(r) for r in rows]

    # ------------------------------------------------------------------
    # Audit events
    # ------------------------------------------------------------------

    def append_task_event(
        self,
        campaign_id: str,
        task_id: str,
        event_type: str,
        *,
        from_status: Optional[TaskStatus] = None,
        to_status: Optional[TaskStatus] = None,
        reason: Optional[str] = None,
        payload: Optional[dict[str, Any]] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> TaskEventRecord:
        """Append an immutable audit event to ``task_events``."""
        now = _utc_now_iso()
        payload_data = {} if payload is None else dict(payload)
        with self._use_conn(conn, write=True) as active_conn:
            cur = active_conn.execute(
                """
                INSERT INTO task_events (
                    campaign_id, task_id, event_type,
                    from_status, to_status, reason, payload_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    campaign_id,
                    task_id,
                    event_type,
                    None if from_status is None else from_status.value,
                    None if to_status is None else to_status.value,
                    reason,
                    json.dumps(payload_data),
                    now,
                ),
            )
            event_id = cur.lastrowid
            if event_id is None:
                raise RuntimeError("Inserted task event did not return lastrowid")
            row = active_conn.execute(
                """
                SELECT id, campaign_id, task_id, event_type,
                       from_status, to_status, reason, payload_json, created_at
                FROM task_events
                WHERE id = ?
                """,
                (int(event_id),),
            ).fetchone()
            if row is None:
                raise RuntimeError(f"Inserted task event {event_id!r} missing")
            return _row_to_task_event(row)

    def list_task_events(
        self,
        campaign_id: str,
        *,
        task_id: Optional[str] = None,
        limit: int = 500,
    ) -> list[TaskEventRecord]:
        """List audit events for a campaign ordered chronologically."""
        sql_limit = _clamp_limit(limit)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, campaign_id, task_id, event_type,
                       from_status, to_status, reason, payload_json, created_at
                FROM task_events
                WHERE campaign_id = ?
                  AND (? IS NULL OR task_id = ?)
                ORDER BY id ASC
                LIMIT ?
                """,
                (campaign_id, task_id, task_id, sql_limit),
            ).fetchall()
            return [_row_to_task_event(r) for r in rows]


__all__ = [
    "DEFAULT_BUSY_TIMEOUT_MS",
    "OrchestratorDB",
    "SCHEMA_VERSION",
]
