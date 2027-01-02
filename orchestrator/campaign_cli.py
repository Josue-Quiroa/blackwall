"""CLI subcommands for orchestrated Blackwall campaigns (run, resume, status, inspect)."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import re
import sqlite3
import sys
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Optional

from rich.console import Console
from rich.table import Table

from pentestagent.config.constants import DEFAULT_MODEL
from pentestagent.llm.budget import BudgetCircuitBreaker, BudgetLimits
from pentestagent.store import (
    CredentialRecord,
    FactStore,
    FindingRecord,
    HostRecord,
    ServiceRecord,
    get_facts_db_path,
    render_facts_markdown,
    set_facts_db_path,
)
from pentestagent.store.sqlite_store import redact_secrets_in_text
from pentestagent.tools.registry import Tool
from pentestagent.workspaces.validation import (
    ScopeError,
    load_targets_file,
    validate_scope,
)

from .artifacts import ArtifactStore
from .contracts import CampaignSpec, CampaignStatus, TaskRecord, TaskStatus
from .db import OrchestratorDB
from .metrics import CampaignMetricsAnalyzer
from .profiles import build_profiled_worker_factory
from .runner import CampaignRunner, CampaignRunResult, RunnerConfig
from .snapshot import SnapshotBuilder
from .state_machine import CampaignNotFoundError, TaskStateMachine
from .strategist import Strategist, StrategistConfig

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_INVALID_ARGS = 2
EXIT_INTERRUPTED = 130

logger = logging.getLogger(__name__)


@dataclass
class CampaignRuntimeDeps:
    """Runtime dependencies injected into ``campaign run`` / ``campaign resume``."""

    llm: Any
    runtime: Any
    available_tools: list[Tool]
    mcp_manager: Any = None
    cleanup: Optional[Callable[[], Awaitable[None]]] = None


DepsFactory = Callable[..., Awaitable[CampaignRuntimeDeps]]


_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{6,}")
_TOKEN_FLAG_RE = re.compile(r"(?i)(--token(?:=|\s+))[^\s\"']+")
_REQUIRED_FACT_TABLES: frozenset[str] = frozenset(
    {"hosts", "services", "credentials", "findings"}
)
_SEVERITY_RANK: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def _resolve_runtime_capabilities(runtime: Any) -> Optional[str]:
    describe = getattr(runtime, "describe_capabilities", None)
    if not callable(describe):
        return None
    raw = describe()
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    return cleaned or None


def _parse_iso_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _ts_ge(ts_value: Optional[str], since_iso: str) -> bool:
    dt_val = _parse_iso_utc(ts_value)
    dt_since = _parse_iso_utc(since_iso)
    if dt_val is not None and dt_since is not None:
        return dt_val >= dt_since
    return str(ts_value or "") >= since_iso


def _redact_multiline(text: str) -> str:
    redacted = redact_secrets_in_text(text)
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _TOKEN_FLAG_RE.sub(r"\1[REDACTED]", redacted)
    return redacted


class _ReadOnlyFactStore(FactStore):
    """Read-only FactStore adapter that never runs migrations or mutates SQLite."""

    def __init__(
        self,
        db_path: Path,
        *,
        busy_timeout_ms: int = 5000,
        since_iso: Optional[str] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms
        self._since_iso = since_iso
        self._scoped_loaded = False
        self._scoped_hosts: list[HostRecord] = []
        self._scoped_services: list[ServiceRecord] = []
        self._scoped_credentials: list[CredentialRecord] = []
        self._scoped_findings: list[FindingRecord] = []

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        timeout_sec = max(1.0, self.busy_timeout_ms / 1000.0)
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=timeout_sec,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
            conn.execute("PRAGMA query_only=ON")
            yield conn
        finally:
            conn.close()

    def load_scoped_snapshot(self) -> int:
        """Load campaign-scoped facts read-only; return omitted pre-existing findings count."""
        if self._since_iso is None:
            self._scoped_loaded = False
            return 0
        since = self._since_iso
        with self._connect() as conn:
            finding_rows = conn.execute(
                """
                SELECT id, external_ref, title, severity, target, status, verified,
                       evidence_cmd, evidence_output, source_tool, created_at
                FROM findings
                ORDER BY id ASC
                """
            ).fetchall()
            host_rows = conn.execute(
                """
                SELECT id, ip_or_host, os, scope_tag, discovered_at
                FROM hosts
                ORDER BY id ASC
                """
            ).fetchall()
            service_rows = conn.execute(
                """
                SELECT s.id, s.host_id, h.ip_or_host AS host, s.port, s.proto,
                       s.service, s.version, s.banner
                FROM services s
                JOIN hosts h ON h.id = s.host_id
                ORDER BY h.ip_or_host ASC, s.port ASC, s.proto ASC
                """
            ).fetchall()
            cred_rows = conn.execute(
                """
                SELECT id, username, secret_type, secret_ref_or_redacted,
                       source, valid, discovered_at
                FROM credentials
                ORDER BY id ASC
                """
            ).fetchall()

        all_findings = [
            FindingRecord(
                id=int(r["id"]),
                external_ref=r["external_ref"],
                title=str(r["title"]),
                severity=str(r["severity"]),
                target=str(r["target"]),
                status=str(r["status"]),
                verified=bool(int(r["verified"])),
                evidence_cmd=r["evidence_cmd"],
                evidence_output=r["evidence_output"],
                source_tool=r["source_tool"],
                created_at=str(r["created_at"]),
            )
            for r in finding_rows
        ]
        scoped_findings = [f for f in all_findings if _ts_ge(f.created_at, since)]
        scoped_findings.sort(
            key=lambda f: (
                _SEVERITY_RANK.get(f.severity, 99),
                0 if f.verified else 1,
                f.id,
            )
        )
        omitted_findings = max(0, len(all_findings) - len(scoped_findings))
        finding_targets = {f.target.strip().lower() for f in scoped_findings}

        all_hosts = [
            HostRecord(
                id=int(r["id"]),
                ip_or_host=str(r["ip_or_host"]),
                os=r["os"],
                scope_tag=r["scope_tag"],
                discovered_at=str(r["discovered_at"]),
            )
            for r in host_rows
        ]
        scoped_hosts = [
            h
            for h in all_hosts
            if _ts_ge(h.discovered_at, since)
            or h.ip_or_host.strip().lower() in finding_targets
        ]
        included_host_keys = {
            h.ip_or_host.strip().lower() for h in scoped_hosts
        } | finding_targets

        all_services = [
            ServiceRecord(
                id=int(r["id"]),
                host_id=int(r["host_id"]),
                host=str(r["host"]),
                port=int(r["port"]),
                proto=str(r["proto"]),
                service=r["service"],
                version=r["version"],
                banner=r["banner"],
            )
            for r in service_rows
        ]
        scoped_services = [
            s for s in all_services if s.host.strip().lower() in included_host_keys
        ]

        all_creds = [
            CredentialRecord(
                id=int(r["id"]),
                username=str(r["username"]),
                secret_type=str(r["secret_type"]),
                secret_ref_or_redacted=str(r["secret_ref_or_redacted"]),
                source=str(r["source"]),
                valid=None if r["valid"] is None else bool(int(r["valid"])),
                discovered_at=str(r["discovered_at"]),
            )
            for r in cred_rows
        ]
        scoped_creds = [c for c in all_creds if _ts_ge(c.discovered_at, since)]

        self._scoped_hosts = scoped_hosts
        self._scoped_services = scoped_services
        self._scoped_credentials = scoped_creds
        self._scoped_findings = scoped_findings
        self._scoped_loaded = True
        return omitted_findings

    def has_facts(self) -> bool:
        if not self._scoped_loaded:
            return super().has_facts()
        return bool(
            self._scoped_hosts
            or self._scoped_services
            or self._scoped_credentials
            or self._scoped_findings
        )

    def query_hosts(
        self,
        *,
        host: Optional[str] = None,
        scope_tag: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[HostRecord]:
        if not self._scoped_loaded:
            return super().query_hosts(host=host, scope_tag=scope_tag, limit=limit)
        items = self._scoped_hosts
        if host is not None:
            key = host.strip().lower()
            items = [h for h in items if h.ip_or_host.lower() == key]
        if scope_tag is not None:
            tag = scope_tag.strip()
            items = [h for h in items if h.scope_tag == tag]
        return items[: min(limit, 500)] if limit is not None else list(items[:100])

    def query_services(
        self,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        proto: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[ServiceRecord]:
        if not self._scoped_loaded:
            return super().query_services(
                host=host, port=port, proto=proto, limit=limit
            )
        items = self._scoped_services
        if host is not None:
            key = host.strip().lower()
            items = [s for s in items if s.host.lower() == key]
        if port is not None:
            items = [s for s in items if s.port == port]
        if proto is not None:
            p = proto.strip().lower()
            items = [s for s in items if s.proto.lower() == p]
        return items[: min(limit, 500)] if limit is not None else list(items[:100])

    def query_credentials(
        self,
        *,
        username: Optional[str] = None,
        secret_type: Optional[str] = None,
        valid: Optional[bool] = None,
        source: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[CredentialRecord]:
        if not self._scoped_loaded:
            return super().query_credentials(
                username=username,
                secret_type=secret_type,
                valid=valid,
                source=source,
                limit=limit,
            )
        items = self._scoped_credentials
        if username is not None:
            u = username.strip()
            items = [c for c in items if c.username == u]
        if secret_type is not None:
            st = secret_type.strip().lower()
            items = [c for c in items if c.secret_type.lower() == st]
        if valid is not None:
            items = [c for c in items if c.valid is valid]
        if source is not None:
            src = source.strip()
            items = [c for c in items if c.source == src]
        return items[: min(limit, 500)] if limit is not None else list(items[:100])

    def query_findings(
        self,
        *,
        host: Optional[str] = None,
        target: Optional[str] = None,
        severity: Optional[str] = None,
        verified: Optional[bool] = None,
        external_ref: Optional[str] = None,
        status: Optional[str] = None,
        source_tool: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> list[FindingRecord]:
        if not self._scoped_loaded:
            return super().query_findings(
                host=host,
                target=target,
                severity=severity,
                verified=verified,
                external_ref=external_ref,
                status=status,
                source_tool=source_tool,
                limit=limit,
            )
        items = self._scoped_findings
        eff_target = target if target is not None else host
        if eff_target is not None:
            tk = eff_target.strip().lower()
            items = [f for f in items if f.target.lower() == tk]
        if severity is not None:
            sev = severity.strip().lower()
            items = [f for f in items if f.severity.lower() == sev]
        if verified is not None:
            items = [f for f in items if f.verified is verified]
        if external_ref is not None:
            ref = external_ref.strip()
            items = [f for f in items if f.external_ref == ref]
        if status is not None:
            stt = status.strip().lower()
            items = [f for f in items if f.status.lower() == stt]
        if source_tool is not None:
            tool = source_tool.strip()
            items = [f for f in items if f.source_tool == tool]
        return items[: min(limit, 500)] if limit is not None else list(items[:100])


def _render_facts_markdown_readonly(
    db_path: Path,
    *,
    since_iso: Optional[str] = None,
) -> tuple[str, int]:
    """Render FactStore Markdown strictly read-only, returning ('', 0) if absent."""
    store = _ReadOnlyFactStore(db_path, since_iso=since_iso)
    with store._connect() as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    existing_tables = {str(r["name"]) for r in rows}
    if not _REQUIRED_FACT_TABLES.issubset(existing_tables):
        return "", 0
    omitted_findings = store.load_scoped_snapshot() if since_iso is not None else 0
    facts_md = render_facts_markdown(store)
    if not facts_md:
        return "", omitted_findings
    return _redact_multiline(facts_md), omitted_findings


def _safe_text(value: Optional[str], *, max_len: int = 240) -> str:
    redacted = redact_secrets_in_text(str(value or ""))
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _TOKEN_FLAG_RE.sub(r"\1[REDACTED]", redacted)
    cleaned = redacted.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max(0, max_len - 3)] + "..."


def _safe_artifact_display_path(
    file_path: str,
    *,
    workspace_dir: Optional[Path] = None,
    campaign_id: Optional[str] = None,
) -> str:
    """Return a bounded, relative display path that never exposes host absolute prefixes."""
    raw = str(file_path or "").strip()
    if not raw:
        return ""
    if workspace_dir is not None:
        try:
            rel = Path(raw).resolve(strict=False).relative_to(
                workspace_dir.resolve(strict=False)
            )
            return redact_secrets_in_text(rel.as_posix())
        except ValueError as exc:
            logger.debug("Artifact path outside workspace_dir: %s", exc)

    is_abs = (
        PureWindowsPath(raw).is_absolute()
        or PurePosixPath(raw).is_absolute()
        or raw.startswith("\\\\")
    )
    normalized = raw.replace("\\", "/")
    if not is_abs and ".." not in PurePosixPath(normalized).parts:
        return redact_secrets_in_text(normalized)

    parts = [p for p in normalized.split("/") if p and p not in (".", "..")]
    if "artifacts" in parts:
        idx = parts.index("artifacts")
        tail = "/".join(parts[max(0, idx - 1) :])
        return redact_secrets_in_text(tail)
    if campaign_id and campaign_id in parts:
        idx = parts.index(campaign_id)
        tail = "/".join(parts[idx:])
        return redact_secrets_in_text(tail)
    basename = parts[-1] if parts else "artifact"
    return redact_secrets_in_text(basename)


def _resolve_db_path(args: argparse.Namespace) -> Path:
    raw = getattr(args, "db_path", None)
    if raw:
        return Path(str(raw))
    return get_facts_db_path()


def _resolve_workspace_dir(args: argparse.Namespace, db_path: Path) -> Path:
    raw = getattr(args, "workspace_dir", None)
    if raw:
        return Path(str(raw))
    return db_path.parent / "campaign_artifacts"


def _resolve_runtime_flags(args: argparse.Namespace, console: Console) -> tuple[bool, bool, bool]:
    use_docker_flag = bool(getattr(args, "docker", False))
    unsafe_local_flag = bool(getattr(args, "unsafe_local", False))
    if use_docker_flag and unsafe_local_flag:
        console.print("[red]Error: --docker and --unsafe-local cannot be used together.[/red]")
        return True, False, False
    if unsafe_local_flag:
        console.print(
            "[yellow]WARNING: --unsafe-local disables Docker isolation.[/yellow]"
        )
        return False, True, True
    return True, False, True


def _validate_positive_finite_float(value: Any, name: str) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    fval = float(value)
    if not math.isfinite(fval) or fval <= 0.0:
        return None
    return fval


def _validate_positive_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 1:
        return None
    return value


def _collect_scope(args: argparse.Namespace) -> list[str]:
    target = getattr(args, "target", None)
    cli_scope = getattr(args, "scope", None)
    targets_file = getattr(args, "targets_file", None)

    combined: list[str] = []
    if target:
        combined.append(str(target).strip())
    if cli_scope:
        for raw_entry in cli_scope:
            for part in str(raw_entry).split(","):
                cleaned = part.strip()
                if cleaned:
                    combined.append(cleaned)
    if targets_file:
        combined.extend(load_targets_file(targets_file))

    if not combined:
        raise ScopeError("--target, --scope, or --targets-file is required")
    return list(validate_scope(combined))


def _build_queue_counts(tasks: list[TaskRecord]) -> dict[str, int]:
    counts: dict[str, int] = {status.value: 0 for status in TaskStatus}
    for task in tasks:
        counts[task.status.value] = counts.get(task.status.value, 0) + 1
    return counts


def _result_exit_code(result: CampaignRunResult) -> int:
    if result.interrupted or result.campaign.status is CampaignStatus.PAUSED:
        return EXIT_INTERRUPTED
    if result.campaign.status is CampaignStatus.COMPLETED:
        return EXIT_OK
    return EXIT_FAILED


def _print_run_summary(
    console: Console,
    result: CampaignRunResult,
    *,
    db_path: Optional[Path] = None,
) -> None:
    c = result.campaign
    table = Table(title="Campaign Run Summary")
    table.add_column("Field", style="cyan")
    table.add_column("Value")
    table.add_row("Campaign ID", c.id)
    table.add_row("Status", c.status.value)
    table.add_row("Planner Cycles", str(result.planner_cycles))
    table.add_row("Tasks Executed", str(result.tasks_executed))
    table.add_row("Cost USD", f"${c.cost_used_usd:.4f} / ${c.max_cost_usd:.4f}")
    table.add_row("Steps", f"{c.steps_used} / {c.max_steps}")
    if db_path is not None:
        table.add_row("Database", _safe_text(str(db_path.resolve()), max_len=300))
    table.add_row("Stop Reason", _safe_text(result.stop_reason, max_len=300))
    console.print(table)


async def _build_default_runtime_deps(
    *,
    model: str,
    use_docker: bool,
    unsafe_local: bool,
    no_mcp: bool,
    budget_breaker: Optional[BudgetCircuitBreaker],
) -> CampaignRuntimeDeps:
    from pentestagent.llm import LLM, ModelConfig
    from pentestagent.tools import get_all_tools

    if not use_docker:
        allow_unsafe = unsafe_local or os.environ.get("PENTESTAGENT_UNSAFE_LOCAL") == "1"
        if not allow_unsafe:
            raise RuntimeError(
                "LocalRuntime is disabled by default. Use DockerRuntime or --unsafe-local."
            )
        from pentestagent.runtime.runtime import LocalRuntime

        runtime: Any = LocalRuntime(allow_unsafe_local=True)
    else:
        from pentestagent.runtime.docker_runtime import DockerRuntime

        runtime = DockerRuntime()

    await runtime.start()
    available_tools = list(get_all_tools())
    mcp_manager: Any = None

    if not no_mcp:
        from pentestagent.mcp import MCPManager

        mcp_manager = MCPManager()
        mcp_tools = await mcp_manager.connect_all()
        available_tools.extend(mcp_tools)
        if hasattr(runtime, "mcp_manager"):
            runtime.mcp_manager = mcp_manager

    llm = LLM(
        model=model,
        config=ModelConfig(temperature=0.7),
        budget_breaker=budget_breaker,
    )

    async def _cleanup() -> None:
        if mcp_manager is not None:
            await mcp_manager.disconnect_all()
        await runtime.stop()

    return CampaignRuntimeDeps(
        llm=llm,
        runtime=runtime,
        available_tools=available_tools,
        mcp_manager=mcp_manager,
        cleanup=_cleanup,
    )


def register_campaign_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the ``campaign`` CLI subcommand group on ``subparsers``."""
    campaign_parser = subparsers.add_parser(
        "campaign", help="Manage orchestrated multi-phase campaigns"
    )
    camp_sub = campaign_parser.add_subparsers(
        dest="campaign_command", help="Campaign commands"
    )

    # campaign run
    run_p = camp_sub.add_parser("run", help="Start a new orchestrated campaign")
    run_p.add_argument("--target", "-t", default=None, help="Primary target host/IP/CIDR")
    run_p.add_argument(
        "--scope",
        action="append",
        default=None,
        help="Additional in-scope targets/CIDRs (repeatable or comma-separated)",
    )
    run_p.add_argument(
        "--targets-file",
        default=None,
        dest="targets_file",
        help="File containing in-scope targets/CIDRs",
    )
    run_p.add_argument(
        "--max-cost",
        "--max-cost-usd",
        type=float,
        default=None,
        dest="max_cost",
        help="Hard maximum campaign cost in USD (required, > 0)",
    )
    run_p.add_argument(
        "--max-steps",
        type=int,
        default=None,
        dest="max_steps",
        help="Hard maximum campaign LLM steps (required, >= 1)",
    )
    run_p.add_argument("--name", default=None, help="Optional campaign name")
    run_p.add_argument(
        "--objective",
        default=None,
        help="Optional campaign objective description",
    )
    run_p.add_argument(
        "--model",
        "-m",
        default=DEFAULT_MODEL,
        help="LLM model identifier",
    )
    run_p.add_argument(
        "--docker",
        "-d",
        action="store_true",
        help="Run tools inside Docker container (default)",
    )
    run_p.add_argument(
        "--unsafe-local",
        action="store_true",
        dest="unsafe_local",
        help="Run tools directly on host without Docker isolation",
    )
    run_p.add_argument(
        "--db",
        "--facts-db",
        default=None,
        dest="db_path",
        help="SQLite database path (defaults to shared FactStore DB)",
    )
    run_p.add_argument(
        "--workspace-dir",
        default=None,
        dest="workspace_dir",
        help="Artifact storage directory for the campaign",
    )
    run_p.add_argument(
        "--no-mcp",
        action="store_true",
        default=False,
        dest="no_mcp",
        help="Skip connecting external MCP servers",
    )
    run_p.add_argument(
        "--max-planner-cycles",
        type=int,
        default=20,
        dest="max_planner_cycles",
        help="Maximum Strategist planning cycles (default: 20)",
    )
    run_p.add_argument(
        "--pricing-file",
        default=None,
        dest="pricing_file",
        help="Optional JSON model pricing table",
    )

    # campaign resume
    res_p = camp_sub.add_parser("resume", help="Resume an existing campaign")
    res_p.add_argument("campaign_id", help="Campaign ID to resume")
    res_p.add_argument(
        "--model",
        "-m",
        default=DEFAULT_MODEL,
        help="LLM model identifier",
    )
    res_p.add_argument(
        "--docker",
        "-d",
        action="store_true",
        help="Run tools inside Docker container (default)",
    )
    res_p.add_argument(
        "--unsafe-local",
        action="store_true",
        dest="unsafe_local",
        help="Run tools directly on host without Docker isolation",
    )
    res_p.add_argument(
        "--db",
        "--facts-db",
        default=None,
        dest="db_path",
        help="SQLite database path (defaults to shared FactStore DB)",
    )
    res_p.add_argument(
        "--workspace-dir",
        default=None,
        dest="workspace_dir",
        help="Artifact storage directory for the campaign",
    )
    res_p.add_argument(
        "--no-mcp",
        action="store_true",
        default=False,
        dest="no_mcp",
        help="Skip connecting external MCP servers",
    )
    res_p.add_argument(
        "--max-planner-cycles",
        type=int,
        default=20,
        dest="max_planner_cycles",
        help="Maximum Strategist planning cycles (default: 20)",
    )
    res_p.add_argument(
        "--pricing-file",
        default=None,
        dest="pricing_file",
        help="Optional JSON model pricing table",
    )

    # campaign status
    stat_p = camp_sub.add_parser("status", help="Show campaign status and budget")
    stat_p.add_argument("campaign_id", help="Campaign ID to query")
    stat_p.add_argument(
        "--db",
        "--facts-db",
        default=None,
        dest="db_path",
        help="SQLite database path (defaults to shared FactStore DB)",
    )

    # campaign inspect
    insp_p = camp_sub.add_parser(
        "inspect", help="Inspect task queue, failed attempts, and artifacts"
    )
    insp_p.add_argument("campaign_id", help="Campaign ID to inspect")
    insp_p.add_argument(
        "--failed-attempts",
        action="store_true",
        default=False,
        dest="failed_attempts",
        help="Include negative memory (failed_attempts) table",
    )
    insp_p.add_argument(
        "--artifacts",
        action="store_true",
        default=False,
        dest="artifacts",
        help="Include persisted artifacts table with safe relative paths",
    )
    insp_p.add_argument(
        "--task",
        default=None,
        dest="task_id",
        help="Filter rows to a specific task ID",
    )
    insp_p.add_argument(
        "--limit",
        type=int,
        default=50,
        help="Maximum rows per section (default: 50)",
    )
    insp_p.add_argument(
        "--db",
        "--facts-db",
        default=None,
        dest="db_path",
        help="SQLite database path (defaults to shared FactStore DB)",
    )
    insp_p.add_argument(
        "--workspace-dir",
        default=None,
        dest="workspace_dir",
        help="Artifact workspace directory for relative path rendering",
    )

    # campaign report
    rep_p = camp_sub.add_parser(
        "report", help="Export read-only benchmark metrics report (md or json)"
    )
    rep_p.add_argument("campaign_id", help="Campaign ID to analyze")
    rep_p.add_argument(
        "--format",
        "-f",
        choices=["md", "json"],
        default="md",
        dest="report_format",
        help="Report output format: md (default) or json",
    )
    rep_p.add_argument(
        "--output",
        "-o",
        default=None,
        dest="output_path",
        help="Optional UTF-8 file path to write the rendered report",
    )
    rep_p.add_argument(
        "--include-facts",
        action="store_true",
        default=False,
        dest="include_facts",
        help="Include read-only FactStore Markdown report alongside metrics",
    )
    rep_p.add_argument(
        "--facts-scope",
        choices=["campaign", "all"],
        default="campaign",
        dest="facts_scope",
        help=(
            "FactStore scope when --include-facts is set: "
            "campaign (default, facts at/after campaign creation) or all"
        ),
    )
    rep_p.add_argument(
        "--db",
        "--facts-db",
        default=None,
        dest="db_path",
        help="SQLite database path (defaults to shared FactStore DB)",
    )

    return campaign_parser


def _build_breaker(
    *,
    max_cost_usd: float,
    max_steps: int,
    pricing_file: Optional[str],
) -> BudgetCircuitBreaker:
    if pricing_file:
        return BudgetCircuitBreaker.from_env_and_cli(
            max_cost_usd=max_cost_usd,
            max_steps=max_steps,
            pricing_file=pricing_file,
            actor="campaign_root",
        )
    return BudgetCircuitBreaker(
        global_limits=BudgetLimits(max_cost_usd=max_cost_usd, max_steps=max_steps),
    )


def handle_campaign_run(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
    deps_factory: Optional[DepsFactory] = None,
) -> int:
    """Execute ``pentestagent campaign run``."""
    out = console if console is not None else Console()
    use_docker, unsafe_local, flags_ok = _resolve_runtime_flags(args, out)
    if not flags_ok:
        return EXIT_INVALID_ARGS

    max_cost = _validate_positive_finite_float(getattr(args, "max_cost", None), "max_cost")
    if max_cost is None:
        out.print("[red]Error: --max-cost must be a positive finite number.[/red]")
        return EXIT_INVALID_ARGS

    max_steps = _validate_positive_int(getattr(args, "max_steps", None))
    if max_steps is None:
        out.print("[red]Error: --max-steps must be a positive integer.[/red]")
        return EXIT_INVALID_ARGS

    max_cycles = _validate_positive_int(getattr(args, "max_planner_cycles", 20))
    if max_cycles is None:
        out.print("[red]Error: --max-planner-cycles must be a positive integer.[/red]")
        return EXIT_INVALID_ARGS

    model = str(getattr(args, "model", None) or DEFAULT_MODEL or "")
    if not model and deps_factory is None:
        out.print("[red]Error: No model configured. Pass --model or set PENTESTAGENT_MODEL.[/red]")
        return EXIT_INVALID_ARGS

    try:
        scope = _collect_scope(args)
    except ScopeError as exc:
        out.print(f"[red]Error: {_safe_text(str(exc))}[/red]")
        return EXIT_INVALID_ARGS

    primary_target = str(getattr(args, "target", None) or scope[0])
    name = str(getattr(args, "name", None) or f"Campaign {primary_target}")
    objective = str(
        getattr(args, "objective", None)
        or f"Assess and verify security exposure for authorized scope ({primary_target})."
    )
    spec = CampaignSpec(
        name=name,
        objective=objective,
        target_scope=scope,
        max_cost_usd=max_cost,
        max_steps=max_steps,
    )

    db_path = _resolve_db_path(args)
    workspace_dir = _resolve_workspace_dir(args, db_path)
    pricing_file = getattr(args, "pricing_file", None)
    no_mcp = bool(getattr(args, "no_mcp", False))

    async def _execute() -> int:
        set_facts_db_path(db_path)
        db_existed_before = db_path.exists()
        db = OrchestratorDB(db_path)
        fact_store = FactStore(db_path)
        if db_existed_before and fact_store.has_facts():
            out.print(
                "[yellow]WARNING: Database already contains FactStore facts from "
                "prior runs. Use a clean --db path per campaign to avoid mixing "
                "findings across campaigns.[/yellow]"
            )
        deps: Optional[CampaignRuntimeDeps] = None
        try:
            breaker = _build_breaker(
                max_cost_usd=max_cost,
                max_steps=max_steps,
                pricing_file=pricing_file,
            )
            factory = deps_factory or _build_default_runtime_deps
            deps = await factory(
                model=model or "test-model",
                use_docker=use_docker,
                unsafe_local=unsafe_local,
                no_mcp=no_mcp,
                budget_breaker=breaker,
            )
            runtime_capabilities = _resolve_runtime_capabilities(deps.runtime)
            store = ArtifactStore(db, workspace_dir)
            sm = TaskStateMachine(db)
            strategist = Strategist(
                db=db,
                llm=deps.llm,
                state_machine=sm,
                budget_breaker=breaker,
                config=StrategistConfig(
                    repair_state_errors=True,
                    validate_tool_profiles=True,
                    max_pending_tasks=8,
                    deduplicate_pending_tasks=True,
                ),
            )
            worker_factory = build_profiled_worker_factory(
                db=db,
                state_machine=sm,
                llm=deps.llm,
                runtime=deps.runtime,
                available_tools=deps.available_tools,
                artifact_store=store,
                budget_breaker=breaker,
                fact_store=fact_store,
                scope=scope,
            )
            runner = CampaignRunner(
                db=db,
                strategist=strategist,
                worker_factory=worker_factory,
                state_machine=sm,
                snapshot_builder=SnapshotBuilder(
                    db, fact_store, runtime_capabilities=runtime_capabilities
                ),
                fact_store=fact_store,
                budget_breaker=breaker,
                config=RunnerConfig(
                    max_planner_cycles=max_cycles,
                    max_total_steps=max_steps,
                    max_cost_usd=max_cost,
                ),
            )
            result = await runner.start_campaign(spec)
            _print_run_summary(out, result, db_path=db_path)
            return _result_exit_code(result)
        finally:
            if deps is not None and deps.cleanup is not None:
                await deps.cleanup()
            db.close()

    return asyncio.run(_execute())


def handle_campaign_resume(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
    deps_factory: Optional[DepsFactory] = None,
) -> int:
    """Execute ``pentestagent campaign resume <campaign_id>``."""
    out = console if console is not None else Console()
    use_docker, unsafe_local, flags_ok = _resolve_runtime_flags(args, out)
    if not flags_ok:
        return EXIT_INVALID_ARGS

    campaign_id = str(getattr(args, "campaign_id", "") or "").strip()
    if not campaign_id:
        out.print("[red]Error: campaign_id is required.[/red]")
        return EXIT_INVALID_ARGS

    max_cycles = _validate_positive_int(getattr(args, "max_planner_cycles", 20))
    if max_cycles is None:
        out.print("[red]Error: --max-planner-cycles must be a positive integer.[/red]")
        return EXIT_INVALID_ARGS

    model = str(getattr(args, "model", None) or DEFAULT_MODEL or "")
    if not model and deps_factory is None:
        out.print("[red]Error: No model configured. Pass --model or set PENTESTAGENT_MODEL.[/red]")
        return EXIT_INVALID_ARGS

    db_path = _resolve_db_path(args)
    if not db_path.exists():
        out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
        return EXIT_INVALID_ARGS

    workspace_dir = _resolve_workspace_dir(args, db_path)
    pricing_file = getattr(args, "pricing_file", None)
    no_mcp = bool(getattr(args, "no_mcp", False))

    async def _execute() -> int:
        set_facts_db_path(db_path)
        db = OrchestratorDB(db_path)
        fact_store = FactStore(db_path)
        deps: Optional[CampaignRuntimeDeps] = None
        try:
            campaign = db.get_campaign(campaign_id)
            if campaign is None:
                out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
                return EXIT_INVALID_ARGS

            remaining_cost = max(0.0, campaign.max_cost_usd - campaign.cost_used_usd)
            remaining_steps = max(0, campaign.max_steps - campaign.steps_used)
            breaker = _build_breaker(
                max_cost_usd=max(remaining_cost, 1e-9),
                max_steps=max(remaining_steps, 1),
                pricing_file=pricing_file,
            )
            factory = deps_factory or _build_default_runtime_deps
            deps = await factory(
                model=model or "test-model",
                use_docker=use_docker,
                unsafe_local=unsafe_local,
                no_mcp=no_mcp,
                budget_breaker=breaker,
            )
            runtime_capabilities = _resolve_runtime_capabilities(deps.runtime)
            store = ArtifactStore(db, workspace_dir)
            sm = TaskStateMachine(db)
            strategist = Strategist(
                db=db,
                llm=deps.llm,
                state_machine=sm,
                budget_breaker=breaker,
                config=StrategistConfig(
                    repair_state_errors=True,
                    validate_tool_profiles=True,
                    max_pending_tasks=8,
                    deduplicate_pending_tasks=True,
                ),
            )
            worker_factory = build_profiled_worker_factory(
                db=db,
                state_machine=sm,
                llm=deps.llm,
                runtime=deps.runtime,
                available_tools=deps.available_tools,
                artifact_store=store,
                budget_breaker=breaker,
                fact_store=fact_store,
                scope=campaign.target_scope,
            )
            runner = CampaignRunner(
                db=db,
                strategist=strategist,
                worker_factory=worker_factory,
                state_machine=sm,
                snapshot_builder=SnapshotBuilder(
                    db, fact_store, runtime_capabilities=runtime_capabilities
                ),
                fact_store=fact_store,
                budget_breaker=breaker,
                config=RunnerConfig(
                    max_planner_cycles=max_cycles,
                    max_total_steps=campaign.max_steps,
                    max_cost_usd=campaign.max_cost_usd,
                ),
            )
            result = await runner.resume_campaign(campaign_id)
            _print_run_summary(out, result, db_path=db_path)
            return _result_exit_code(result)
        finally:
            if deps is not None and deps.cleanup is not None:
                await deps.cleanup()
            db.close()

    return asyncio.run(_execute())


def handle_campaign_status(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
) -> int:
    """Execute read-only ``pentestagent campaign status <campaign_id>``."""
    out = console if console is not None else Console()
    campaign_id = str(getattr(args, "campaign_id", "") or "").strip()
    if not campaign_id:
        out.print("[red]Error: campaign_id is required.[/red]")
        return EXIT_INVALID_ARGS

    db_path = _resolve_db_path(args)
    if not db_path.exists():
        out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
        return EXIT_INVALID_ARGS

    db = OrchestratorDB(db_path)
    try:
        campaign = db.get_campaign(campaign_id)
        if campaign is None:
            out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
            return EXIT_INVALID_ARGS

        tasks = db.list_tasks(campaign_id, limit=5000)
        counts = _build_queue_counts(tasks)
        events = db.list_task_events(campaign_id, limit=500)
        last_activity = (
            f"{events[-1].created_at} [{events[-1].event_type}] "
            f"{_safe_text(events[-1].reason, max_len=140)}"
            if events
            else f"{campaign.updated_at} (no task events yet)"
        )

        meta_table = Table(title=f"Campaign Status: {campaign.id}")
        meta_table.add_column("Field", style="cyan")
        meta_table.add_column("Value")
        meta_table.add_row("Name", _safe_text(campaign.name, max_len=120))
        meta_table.add_row("Objective", _safe_text(campaign.objective, max_len=160))
        meta_table.add_row("Status", campaign.status.value)
        meta_table.add_row("Scope", ", ".join(campaign.target_scope))
        cost_pct = (
            min(100.0, (campaign.cost_used_usd / campaign.max_cost_usd) * 100.0)
            if campaign.max_cost_usd > 0
            else 0.0
        )
        steps_pct = (
            min(100.0, (campaign.steps_used / campaign.max_steps) * 100.0)
            if campaign.max_steps > 0
            else 0.0
        )
        meta_table.add_row(
            "Cost USD",
            f"${campaign.cost_used_usd:.2f} / ${campaign.max_cost_usd:.2f} ({cost_pct:.1f}%)",
        )
        meta_table.add_row(
            "Steps",
            f"{campaign.steps_used} / {campaign.max_steps} ({steps_pct:.1f}%)",
        )
        meta_table.add_row("Updated At", campaign.updated_at)
        meta_table.add_row("Last Activity", last_activity)
        out.print(meta_table)

        queue_table = Table(title="Task Queue Progress")
        for col in (
            "pending",
            "running",
            "completed",
            "failed",
            "stuck",
            "exhausted",
            "interrupted",
            "cancelled",
            "total",
        ):
            queue_table.add_column(col, justify="right")
        queue_table.add_row(
            str(counts["pending"]),
            str(counts["running"]),
            str(counts["completed"]),
            str(counts["failed"]),
            str(counts["stuck"]),
            str(counts["exhausted"]),
            str(counts["interrupted"]),
            str(counts["cancelled"]),
            str(len(tasks)),
        )
        out.print(queue_table)
        return EXIT_OK
    finally:
        db.close()


def handle_campaign_inspect(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
) -> int:
    """Execute read-only ``pentestagent campaign inspect <campaign_id>``."""
    out = console if console is not None else Console()
    campaign_id = str(getattr(args, "campaign_id", "") or "").strip()
    if not campaign_id:
        out.print("[red]Error: campaign_id is required.[/red]")
        return EXIT_INVALID_ARGS

    limit = _validate_positive_int(getattr(args, "limit", 50))
    if limit is None:
        out.print("[red]Error: --limit must be a positive integer.[/red]")
        return EXIT_INVALID_ARGS

    db_path = _resolve_db_path(args)
    if not db_path.exists():
        out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
        return EXIT_INVALID_ARGS

    workspace_dir = _resolve_workspace_dir(args, db_path)
    task_filter = getattr(args, "task_id", None)
    show_failures = bool(getattr(args, "failed_attempts", False))
    show_artifacts = bool(getattr(args, "artifacts", False))

    db = OrchestratorDB(db_path)
    try:
        campaign = db.get_campaign(campaign_id)
        if campaign is None:
            out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
            return EXIT_INVALID_ARGS

        tasks = db.list_tasks(campaign_id, limit=min(limit, 5000))
        if task_filter:
            tasks = [t for t in tasks if t.id == task_filter]

        task_table = Table(title=f"Tasks: {campaign.id}")
        task_table.add_column("ID", style="cyan")
        task_table.add_column("Phase")
        task_table.add_column("Profile")
        task_table.add_column("Host")
        task_table.add_column("Status")
        task_table.add_column("Prio", justify="right")
        task_table.add_column("Attempts", justify="right")
        task_table.add_column("Steps", justify="right")
        task_table.add_column("Cost", justify="right")
        task_table.add_column("Summary")

        for task in tasks:
            task_table.add_row(
                task.id,
                task.phase.value,
                task.tool_profile,
                _safe_text(task.host, max_len=64),
                task.status.value,
                str(task.priority),
                f"{task.attempts}/{task.max_attempts}",
                f"{task.steps_used}/{task.max_steps}",
                f"${task.cost_used_usd:.2f}/${task.max_cost_usd:.2f}",
                _safe_text(task.result_summary or task.objective, max_len=80),
            )
        out.print(task_table)

        if show_failures:
            failures = db.list_failed_attempts(
                campaign_id, task_id=task_filter, limit=limit
            )
            fail_table = Table(title=f"Failed Attempts (Negative Memory): {campaign.id}")
            fail_table.add_column("Host")
            fail_table.add_column("Service")
            fail_table.add_column("Technique")
            fail_table.add_column("Reason")
            fail_table.add_column("Artifact")
            for fa in failures:
                fail_table.add_row(
                    _safe_text(fa.host, max_len=64),
                    _safe_text(fa.service, max_len=40),
                    _safe_text(fa.technique, max_len=60),
                    _safe_text(fa.reason, max_len=120),
                    fa.evidence_artifact_id or "-",
                )
            out.print(fail_table)

        if show_artifacts:
            artifacts = db.list_artifacts(
                campaign_id, task_id=task_filter, limit=limit
            )
            art_table = Table(title=f"Artifacts: {campaign.id}")
            art_table.add_column("ID", style="cyan")
            art_table.add_column("Task")
            art_table.add_column("Step", justify="right")
            art_table.add_column("Tool")
            art_table.add_column("Exit", justify="right")
            art_table.add_column("Bytes", justify="right")
            art_table.add_column("Lines", justify="right")
            art_table.add_column("Path")
            art_table.add_column("SHA256")
            for art in artifacts:
                rel_path = _safe_artifact_display_path(
                    art.file_path,
                    workspace_dir=workspace_dir,
                    campaign_id=campaign.id,
                )
                art_table.add_row(
                    art.id,
                    art.task_id,
                    str(art.step_number),
                    _safe_text(art.tool_name, max_len=40),
                    str(art.exit_code),
                    str(art.byte_size),
                    str(art.line_count),
                    rel_path,
                    art.sha256[:12],
                )
            out.print(art_table)

        return EXIT_OK
    finally:
        db.close()


def handle_campaign_report(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
) -> int:
    """Execute read-only ``pentestagent campaign report <campaign_id>``."""
    err_out = console if console is not None else Console()
    campaign_id = str(getattr(args, "campaign_id", "") or "").strip()
    if not campaign_id:
        err_out.print("[red]Error: campaign_id is required.[/red]")
        return EXIT_INVALID_ARGS

    report_format = str(getattr(args, "report_format", "md") or "md").lower()
    if report_format not in ("md", "json"):
        err_out.print("[red]Error: --format must be 'md' or 'json'.[/red]")
        return EXIT_INVALID_ARGS

    facts_scope = str(getattr(args, "facts_scope", "campaign") or "campaign").lower()
    if facts_scope not in ("campaign", "all"):
        err_out.print("[red]Error: --facts-scope must be 'campaign' or 'all'.[/red]")
        return EXIT_INVALID_ARGS

    db_path = _resolve_db_path(args)
    if not db_path.exists():
        err_out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
        return EXIT_INVALID_ARGS

    analyzer = CampaignMetricsAnalyzer(db_path)
    try:
        report = analyzer.analyze(campaign_id)
    except CampaignNotFoundError:
        err_out.print(f"[red]Error: Campaign not found: {_safe_text(campaign_id)}[/red]")
        return EXIT_INVALID_ARGS

    rendered = (
        analyzer.to_json(report)
        if report_format == "json"
        else analyzer.to_markdown(report)
    )

    if bool(getattr(args, "include_facts", False)):
        since_iso = report.created_at if facts_scope == "campaign" else None
        facts_md, omitted_count = _render_facts_markdown_readonly(
            db_path, since_iso=since_iso
        )
        if report_format == "json":
            payload = json.loads(rendered)
            payload["facts_markdown"] = facts_md
            payload["facts_scope"] = facts_scope
            payload["preexisting_findings_omitted"] = omitted_count
            rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        else:
            note = (
                f"> *Note: `--facts-scope campaign` omitted {omitted_count} "
                "pre-existing finding(s) recorded before campaign creation; "
                "pass `--facts-scope all` to include all database facts.*\n\n"
                if omitted_count > 0
                else ""
            )
            if facts_md.strip():
                facts_section = note + facts_md.lstrip()
            elif facts_scope == "campaign" and omitted_count > 0:
                facts_section = (
                    note + "*No facts recorded in FactStore for this campaign.*\n"
                )
            else:
                facts_section = (
                    note + "*No facts recorded in FactStore for this database.*\n"
                )
            rendered = (
                rendered.rstrip()
                + "\n\n---\n\n# FactStore Findings Report\n\n"
                + facts_section
            )

    output_path_raw = getattr(args, "output_path", None)
    if output_path_raw:
        out_path = Path(str(output_path_raw))
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        err_out.print(
            f"Report saved to {_safe_text(str(out_path), max_len=240)} ({report_format})."
        )
        return EXIT_OK

    if console is None:
        # Emit raw UTF-8 text without Rich ANSI codes or line wrapping so
        # `pentestagent campaign report <id> --format json | ConvertFrom-Json`
        # always parses cleanly in PowerShell.
        sys.stdout.write(rendered if rendered.endswith("\n") else rendered + "\n")
    else:
        console.print(rendered, markup=False, highlight=False, soft_wrap=True)
    return EXIT_OK


def handle_campaign_command(
    args: argparse.Namespace,
    *,
    console: Optional[Console] = None,
    deps_factory: Optional[DepsFactory] = None,
) -> int:
    """Dispatch ``pentestagent campaign <subcommand>``."""
    out = console if console is not None else Console()
    sub = getattr(args, "campaign_command", None)
    if sub == "run":
        return handle_campaign_run(args, console=out, deps_factory=deps_factory)
    if sub == "resume":
        return handle_campaign_resume(args, console=out, deps_factory=deps_factory)
    if sub == "status":
        return handle_campaign_status(args, console=out)
    if sub == "inspect":
        return handle_campaign_inspect(args, console=out)
    if sub == "report":
        return handle_campaign_report(args, console=console)
    out.print("[yellow]Use 'pentestagent campaign --help' for available commands.[/yellow]")
    return EXIT_INVALID_ARGS


__all__ = [
    "CampaignRuntimeDeps",
    "EXIT_FAILED",
    "EXIT_INTERRUPTED",
    "EXIT_INVALID_ARGS",
    "EXIT_OK",
    "handle_campaign_command",
    "handle_campaign_inspect",
    "handle_campaign_report",
    "handle_campaign_resume",
    "handle_campaign_run",
    "handle_campaign_status",
    "register_campaign_subparser",
]
