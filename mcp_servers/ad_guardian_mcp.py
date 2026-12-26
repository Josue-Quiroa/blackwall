#!/usr/bin/env python3
"""Read-only STDIO MCP server integrating ad-guardian with Blackwall.

Implements exactly five bounded tools over JSON-RPC 2.0 newline-delimited STDIO
using Python stdlib only (plus local ``pentestagent.store`` for FactStore access):
  1. adg_run_audit
  2. adg_list_findings
  3. adg_get_finding
  4. adg_suggest_remediation
  5. adg_attach_poc

Security invariants:
- Strictly read-only over Active Directory (no remediation execution ever).
- Zero shell=True / create_subprocess_shell / os.system / eval / exec.
- Explicit argv arrays with timeouts on every subprocess call.
- Strict target validation against PowerShell parameter injection.
- Fail-closed SHA-256 verification and path containment for PS 5.1+ scripts.
- Explicit UTF-8 STDIO framing for Windows compatibility.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

RULE_IDS: tuple[str, ...] = (
    "AD-001",
    "AD-002",
    "AD-003",
    "AD-004",
    "AD-005",
    "AD-006",
    "AD-007",
    "AD-008",
)
_RULE_ID_SET: frozenset[str] = frozenset(RULE_IDS)
VALID_STATUSES: frozenset[str] = frozenset({"fail", "pass", "indeterminate"})
VALID_LIST_STATUSES: frozenset[str] = VALID_STATUSES | {"all"}
VALID_SEVERITIES: frozenset[str] = frozenset(
    {"critical", "high", "medium", "low", "info"}
)
VALID_LANGUAGES: frozenset[str] = frozenset({"es", "en"})

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

MAX_JSON_FILE_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_GET_FINDING_BYTES = 256 * 1024  # 256 KB (< 1 MB StdioTransport limit)
MAX_EVIDENCE_FIELD_CHARS = 4000
MAX_TARGET_LENGTH = 253
MIN_TIMEOUT_SECONDS = 5
MAX_TIMEOUT_SECONDS = 600
DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_PAGE_LIMIT = 25
MAX_PAGE_LIMIT = 100

_DNS_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$"
)
_FORBIDDEN_TARGET_CHARS = frozenset(
    {" ", "\t", "\r", "\n", "\x00", '"', "'", "`", "$", ";", "|", "&", "<", ">", "(", ")", "{", "}", "\\", "/"}
)


class AdGuardianError(Exception):
    """Base error for ad-guardian MCP operations."""


class ValidationError(AdGuardianError):
    """Raised when tool arguments, targets, paths, or JSON schema fail validation."""


class IntegrityError(AdGuardianError):
    """Raised when remediation script or manifest integrity verification fails."""


class NotFoundError(AdGuardianError):
    """Raised when a requested audit, rule, or affected object is not found."""


def _has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def validate_rule_id(rule_id: Any) -> str:
    """Validate and normalize a canonical rule ID (AD-001..AD-008)."""
    if not isinstance(rule_id, str):
        raise ValidationError(f"rule_id must be one of {RULE_IDS}")
    norm = rule_id.strip().upper()
    if norm not in _RULE_ID_SET:
        raise ValidationError(f"Invalid rule_id '{rule_id}'. Expected one of {RULE_IDS}")
    return norm


def validate_timeout_seconds(timeout_seconds: Any) -> int:
    """Validate subprocess timeout in [5, 600] seconds."""
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise ValidationError("timeout_seconds must be an integer")
    if not (MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS):
        raise ValidationError(
            f"timeout_seconds must be between {MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}"
        )
    return timeout_seconds


def validate_live_target(target: Any) -> str:
    """Strictly validate a live DC/domain target against PowerShell parameter injection."""
    if not isinstance(target, str):
        raise ValidationError("target must be a non-empty string")
    if _has_control_chars(target):
        raise ValidationError("target contains forbidden control characters")
    cleaned = target.strip()
    if not cleaned:
        raise ValidationError("target must be a non-empty string")
    if len(cleaned) > MAX_TARGET_LENGTH:
        raise ValidationError(f"target exceeds maximum length of {MAX_TARGET_LENGTH}")
    if cleaned.startswith("-"):
        raise ValidationError("target must not start with '-' (parameter injection rejected)")
    if any(ch in _FORBIDDEN_TARGET_CHARS for ch in cleaned):
        raise ValidationError("target contains forbidden characters")

    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    if not _DNS_HOSTNAME_RE.match(cleaned):
        raise ValidationError(f"target '{cleaned}' is not a valid IP address or DNS hostname")
    return cleaned


def validate_json_file(raw_path: Any, *, label: str = "path") -> Path:
    """Validate an existing regular .json file within the maximum allowed byte size."""
    if not isinstance(raw_path, str):
        raise ValidationError(f"{label} must be a non-empty string")
    if _has_control_chars(raw_path):
        raise ValidationError(f"{label} contains forbidden control characters")
    text = raw_path.strip()
    if not text:
        raise ValidationError(f"{label} must be a non-empty string")

    path = Path(text)
    if path.suffix.lower() != ".json":
        raise ValidationError(f"{label} must have a .json extension")
    if not path.exists():
        raise ValidationError(f"{label} does not exist: {path.name}")
    if not path.is_file():
        raise ValidationError(f"{label} must be a regular file: {path.name}")

    file_size = path.stat().st_size
    if file_size > MAX_JSON_FILE_BYTES:
        raise ValidationError(
            f"{label} exceeds maximum size limit of {MAX_JSON_FILE_BYTES} bytes"
        )
    return path.resolve()


def load_and_validate_audit_result(path: Path) -> dict[str, Any]:
    """Read and validate an ad-guardian AuditResult JSON file (contract v1.0.0)."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AdGuardianError(f"Failed to read audit result file: {path.name}") from exc
    except UnicodeDecodeError as exc:
        raise ValidationError(f"Audit result file is not valid UTF-8: {path.name}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON in {path.name}: {exc.msg}") from exc

    return validate_audit_result(data)


def validate_audit_result(data: Any) -> dict[str, Any]:
    """Validate core structural invariants of contracts/schema.json v1.0.0 AuditResult."""
    if not isinstance(data, dict):
        raise ValidationError("AuditResult must be a JSON object")
    if data.get("schema_type") != "audit_result":
        raise ValidationError("Invalid schema_type: expected 'audit_result'")
    if data.get("schema_version") != "1.0.0":
        raise ValidationError("Invalid schema_version: expected '1.0.0'")

    for key in ("metadata", "summary", "findings", "remediation_manifest"):
        if key not in data:
            raise ValidationError(f"Missing required top-level key: '{key}'")

    metadata = data["metadata"]
    if not isinstance(metadata, dict):
        raise ValidationError("metadata must be an object")
    for req_meta in ("audit_id", "domain_dns_root", "domain_sid"):
        val = metadata.get(req_meta)
        if not isinstance(val, str) or not val.strip():
            raise ValidationError(f"metadata.{req_meta} must be a non-empty string")

    summary = data["summary"]
    if not isinstance(summary, dict):
        raise ValidationError("summary must be an object")
    for req_sum in ("risk_score", "risk_level", "coverage_confidence", "score_breakdown"):
        if req_sum not in summary:
            raise ValidationError(f"summary.{req_sum} is required")

    findings = data["findings"]
    if not isinstance(findings, list) or len(findings) != len(RULE_IDS):
        raise ValidationError("findings must contain exactly 8 rules (AD-001..AD-008)")

    seen_rules: set[str] = set()
    for item in findings:
        if not isinstance(item, dict):
            raise ValidationError("Each finding entry must be an object")
        rule_id = validate_rule_id(item.get("rule_id"))
        if rule_id in seen_rules:
            raise ValidationError(f"Duplicate rule_id in findings: {rule_id}")
        seen_rules.add(rule_id)
        if item.get("status") not in VALID_STATUSES:
            raise ValidationError(f"Invalid status for {rule_id}")
        if item.get("severity") not in VALID_SEVERITIES:
            raise ValidationError(f"Invalid severity for {rule_id}")
        affected = item.get("affected_objects")
        if not isinstance(affected, list):
            raise ValidationError(f"affected_objects must be a list for {rule_id}")

    if seen_rules != _RULE_ID_SET:
        missing = sorted(_RULE_ID_SET - seen_rules)
        raise ValidationError(f"Missing required rules: {missing}")

    if not isinstance(data["remediation_manifest"], dict):
        raise ValidationError("remediation_manifest must be an object")

    return data


def build_external_ref(
    domain_sid: str, rule_id: str, object_id: Optional[str] = None
) -> str:
    """Build canonical FactStore findings.external_ref for an ad-guardian finding."""
    norm_rule = validate_rule_id(rule_id)
    clean_sid = domain_sid.strip()
    if not clean_sid:
        raise ValidationError("domain_sid must be non-empty")
    if object_id is not None:
        clean_obj = object_id.strip()
        if clean_obj:
            return f"adg:{clean_sid}:{norm_rule}:{clean_obj}"
    return f"adg:{clean_sid}:{norm_rule}"


def _resolve_powershell_executable() -> str:
    for candidate in ("powershell.exe", "pwsh.exe", "powershell", "pwsh"):
        found = shutil.which(candidate)
        if found:
            return found
    return "powershell.exe"


def _truncate_text(text: str, max_chars: int = MAX_EVIDENCE_FIELD_CHARS) -> str:
    if len(text) <= max_chars:
        return text
    return f"{text[:max_chars]}... (truncated, {len(text)} chars)"


def _sanitize_evidence(obj: Any) -> Any:
    """Bound oversized evidence strings inside affected_objects."""
    if isinstance(obj, str):
        return _truncate_text(obj)
    if isinstance(obj, list):
        return [_sanitize_evidence(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): _sanitize_evidence(v) for k, v in obj.items()}
    return obj


@dataclass(frozen=True)
class AdGuardianConfig:
    """Resolved paths and runtime configuration for ad-guardian integration."""

    root: Optional[Path] = None
    engine_bin: Optional[Path] = None
    collector_script: Optional[Path] = None
    workdir: Optional[Path] = None

    @classmethod
    def from_env(cls) -> "AdGuardianConfig":
        root_env = os.environ.get("AD_GUARDIAN_ROOT", "").strip()
        engine_env = os.environ.get("AD_GUARDIAN_ENGINE_BIN", "").strip()
        collector_env = os.environ.get("AD_GUARDIAN_COLLECTOR_SCRIPT", "").strip()
        workdir_env = os.environ.get("AD_GUARDIAN_WORKDIR", "").strip()
        return cls(
            root=Path(root_env) if root_env else None,
            engine_bin=Path(engine_env) if engine_env else None,
            collector_script=Path(collector_env) if collector_env else None,
            workdir=Path(workdir_env) if workdir_env else None,
        )

    def resolve_engine_bin(self) -> Path:
        if self.engine_bin is not None:
            if not self.engine_bin.is_file():
                raise AdGuardianError(
                    f"Configured ad-guardian engine binary not found: {self.engine_bin}"
                )
            return self.engine_bin.resolve()

        if self.root is not None:
            candidates = (
                self.root / "target" / "release" / "ad-guardian-engine.exe",
                self.root / "bin" / "ad-guardian-engine.exe",
                self.root / "target" / "debug" / "ad-guardian-engine.exe",
                self.root / "target" / "release" / "ad-guardian-engine",
                self.root / "target" / "debug" / "ad-guardian-engine",
            )
            for candidate in candidates:
                if candidate.is_file():
                    return candidate.resolve()

        raise AdGuardianError(
            "ad-guardian engine binary not found. Set AD_GUARDIAN_ENGINE_BIN or AD_GUARDIAN_ROOT."
        )

    def resolve_collector_script(self) -> Path:
        if self.collector_script is not None:
            if not self.collector_script.is_file():
                raise AdGuardianError(
                    f"Configured collector script not found: {self.collector_script}"
                )
            return self.collector_script.resolve()

        if self.root is not None:
            candidate = self.root / "core-collector" / "Invoke-ADGuardianCollector.ps1"
            if candidate.is_file():
                return candidate.resolve()

        raise AdGuardianError(
            "Invoke-ADGuardianCollector.ps1 not found. "
            "Set AD_GUARDIAN_COLLECTOR_SCRIPT or AD_GUARDIAN_ROOT."
        )

    def resolve_workdir(self) -> Path:
        if self.workdir is not None:
            self.workdir.mkdir(parents=True, exist_ok=True)
            return self.workdir.resolve()
        facts_env = os.environ.get("PENTESTAGENT_FACTS_DB", "").strip()
        if facts_env:
            base = Path(facts_env).resolve().parent / "ad_guardian_runs"
        else:
            base = Path(tempfile.gettempdir()) / "blackwall_ad_guardian"
        base.mkdir(parents=True, exist_ok=True)
        return base


@dataclass
class CachedAudit:
    """In-memory cached AuditResult and optional remediation directory."""

    audit_result: dict[str, Any]
    remediation_dir: Optional[Path]
    source_mode: str


class AdGuardianService:
    """Read-only domain service implementing the 5 ad-guardian MCP tools."""

    def __init__(self, config: Optional[AdGuardianConfig] = None) -> None:
        self.config = config if config is not None else AdGuardianConfig.from_env()
        self._audits: dict[str, CachedAudit] = {}
        self._latest_audit_id: Optional[str] = None

    def _get_cached(self, audit_id: Optional[str] = None) -> CachedAudit:
        if audit_id is not None and audit_id.strip():
            key = audit_id.strip()
            cached = self._audits.get(key)
            if cached is None:
                raise NotFoundError(f"Audit ID not found in session cache: {key}")
            return cached
        if self._latest_audit_id is None or self._latest_audit_id not in self._audits:
            raise NotFoundError("No audit loaded yet. Run adg_run_audit first.")
        return self._audits[self._latest_audit_id]

    def _cache_audit(
        self,
        audit_result: dict[str, Any],
        remediation_dir: Optional[Path],
        source_mode: str,
    ) -> dict[str, Any]:
        audit_id = str(audit_result["metadata"]["audit_id"])
        resolved_rem = (
            remediation_dir.resolve()
            if remediation_dir is not None and remediation_dir.is_dir()
            else None
        )
        self._audits[audit_id] = CachedAudit(
            audit_result=audit_result,
            remediation_dir=resolved_rem,
            source_mode=source_mode,
        )
        self._latest_audit_id = audit_id

        metadata = audit_result["metadata"]
        summary = audit_result["summary"]
        return {
            "audit_id": audit_id,
            "source_mode": source_mode,
            "domain_dns_root": metadata["domain_dns_root"],
            "domain_netbios_name": metadata.get("domain_netbios_name"),
            "domain_sid": metadata["domain_sid"],
            "functional_level_name": metadata.get("functional_level_name"),
            "language": metadata.get("language"),
            "risk_score": summary["risk_score"],
            "risk_level": summary["risk_level"],
            "coverage_confidence": summary["coverage_confidence"],
            "score_breakdown": summary["score_breakdown"],
            "remediation_dir_available": resolved_rem is not None,
        }

    def _run_subprocess(self, argv: list[str], *, timeout_seconds: int, label: str) -> None:
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise AdGuardianError(
                f"{label} timed out after {timeout_seconds} seconds"
            ) from exc
        except OSError as exc:
            raise AdGuardianError(f"Failed to execute {label}: {type(exc).__name__}") from exc

        if proc.returncode != 0:
            raise AdGuardianError(f"{label} failed with exit code {proc.returncode}")

    def _execute_engine(
        self,
        *,
        snapshot_path: Path,
        run_dir: Path,
        language: str,
        timeout_seconds: int,
    ) -> tuple[dict[str, Any], Path]:
        engine_bin = self.config.resolve_engine_bin()
        audit_out = run_dir / "audit_result.json"
        rem_dir = run_dir / "remediation"
        rem_dir.mkdir(parents=True, exist_ok=True)
        argv = [
            str(engine_bin),
            "--input",
            str(snapshot_path),
            "--output",
            str(audit_out),
            "--remediation-dir",
            str(rem_dir),
            "--language",
            language,
        ]
        self._run_subprocess(argv, timeout_seconds=timeout_seconds, label="ad-guardian engine")
        validated_out = validate_json_file(str(audit_out), label="audit_result_output")
        return load_and_validate_audit_result(validated_out), rem_dir

    def run_audit(
        self,
        *,
        audit_result_path: Optional[str] = None,
        snapshot_path: Optional[str] = None,
        target: Optional[str] = None,
        remediation_dir: Optional[str] = None,
        language: str = "es",
        query_all_dcs: bool = False,
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        """Run or load a read-only AD audit via exactly one mutually exclusive mode."""
        norm_modes = [
            ("audit_result_path", audit_result_path),
            ("snapshot_path", snapshot_path),
            ("target", target),
        ]
        active_modes = [
            (name, val)
            for name, val in norm_modes
            if val is not None and (not isinstance(val, str) or val.strip() != "")
        ]
        if len(active_modes) != 1:
            raise ValidationError(
                "Provide exactly one of: audit_result_path, snapshot_path, or target"
            )

        if not isinstance(language, str) or language.strip().lower() not in VALID_LANGUAGES:
            raise ValidationError("language must be 'es' or 'en'")
        norm_lang = language.strip().lower()
        timeout = validate_timeout_seconds(timeout_seconds)
        if not isinstance(query_all_dcs, bool):
            raise ValidationError("query_all_dcs must be a boolean")

        mode_name, mode_val = active_modes[0]

        if mode_name == "audit_result_path":
            audit_path = validate_json_file(mode_val, label="audit_result_path")
            audit_result = load_and_validate_audit_result(audit_path)
            rem_path: Optional[Path] = None
            if remediation_dir is not None and remediation_dir.strip():
                candidate = Path(remediation_dir.strip())
                if _has_control_chars(remediation_dir) or not candidate.is_dir():
                    raise ValidationError("remediation_dir must be an existing directory")
                rem_path = candidate.resolve()
            else:
                sibling = audit_path.parent / "remediation"
                if sibling.is_dir():
                    rem_path = sibling
            return self._cache_audit(audit_result, rem_path, "audit_result_path")

        run_dir = self.config.resolve_workdir() / f"run_{uuid.uuid4().hex[:12]}"
        run_dir.mkdir(parents=True, exist_ok=True)

        if mode_name == "snapshot_path":
            snap_path = validate_json_file(mode_val, label="snapshot_path")
            audit_result, rem_dir = self._execute_engine(
                snapshot_path=snap_path,
                run_dir=run_dir,
                language=norm_lang,
                timeout_seconds=timeout,
            )
            return self._cache_audit(audit_result, rem_dir, "snapshot_path")

        clean_target = validate_live_target(mode_val)
        collector_script = self.config.resolve_collector_script()
        snap_out = run_dir / "snapshot.json"
        ps_argv = [
            _resolve_powershell_executable(),
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(collector_script),
            "-OutputPath",
            str(snap_out),
            "-Server",
            clean_target,
            "-TimeoutSeconds",
            str(timeout),
        ]
        if query_all_dcs:
            ps_argv.append("-QueryAllDcsForLastLogon")

        self._run_subprocess(
            ps_argv,
            timeout_seconds=timeout,
            label="ad-guardian collector",
        )
        validated_snap = validate_json_file(str(snap_out), label="collector_snapshot")
        audit_result, rem_dir = self._execute_engine(
            snapshot_path=validated_snap,
            run_dir=run_dir,
            language=norm_lang,
            timeout_seconds=timeout,
        )
        return self._cache_audit(audit_result, rem_dir, "target")

    def _find_rule(self, audit_result: dict[str, Any], rule_id: str) -> dict[str, Any]:
        norm_rule = validate_rule_id(rule_id)
        for finding in audit_result["findings"]:
            if finding.get("rule_id") == norm_rule:
                return finding
        raise NotFoundError(f"Rule not found: {norm_rule}")

    def list_findings(
        self,
        *,
        audit_id: Optional[str] = None,
        status: str = "fail",
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Return compact, sorted summaries of AD-001..AD-008 findings."""
        cached = self._get_cached(audit_id)
        if not isinstance(status, str) or status.strip().lower() not in VALID_LIST_STATUSES:
            raise ValidationError(
                f"status must be one of {sorted(VALID_LIST_STATUSES)}"
            )
        norm_status = status.strip().lower()

        norm_severity: Optional[str] = None
        if severity is not None and severity.strip():
            norm_severity = severity.strip().lower()
            if norm_severity not in VALID_SEVERITIES:
                raise ValidationError(
                    f"severity must be one of {sorted(VALID_SEVERITIES)}"
                )

        norm_rule: Optional[str] = None
        if rule_id is not None and rule_id.strip():
            norm_rule = validate_rule_id(rule_id)

        selected: list[dict[str, Any]] = []
        for finding in cached.audit_result["findings"]:
            if norm_status != "all" and finding["status"] != norm_status:
                continue
            if norm_severity is not None and finding["severity"] != norm_severity:
                continue
            if norm_rule is not None and finding["rule_id"] != norm_rule:
                continue
            rem = finding.get("remediation")
            selected.append(
                {
                    "rule_id": finding["rule_id"],
                    "title": finding["title"],
                    "status": finding["status"],
                    "severity": finding["severity"],
                    "category": finding["category"],
                    "mitre_attack": list(finding.get("mitre_attack", [])),
                    "affected_count": int(finding.get("affected_count", 0)),
                    "risk_contribution": finding.get("risk_contribution", 0.0),
                    "remediation_tier": rem.get("tier") if isinstance(rem, dict) else None,
                    "has_remediation": isinstance(rem, dict),
                }
            )

        selected.sort(
            key=lambda item: (
                _SEVERITY_ORDER.get(item["severity"], 99),
                item["rule_id"],
            )
        )
        return {
            "audit_id": cached.audit_result["metadata"]["audit_id"],
            "domain_sid": cached.audit_result["metadata"]["domain_sid"],
            "count": len(selected),
            "findings": selected,
        }

    def get_finding(
        self,
        rule_id: str,
        *,
        audit_id: Optional[str] = None,
        object_id: Optional[str] = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> dict[str, Any]:
        """Return detailed rule metadata and paginated affected_objects."""
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValidationError("offset must be an integer >= 0")
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not (1 <= limit <= MAX_PAGE_LIMIT)
        ):
            raise ValidationError(f"limit must be an integer between 1 and {MAX_PAGE_LIMIT}")

        cached = self._get_cached(audit_id)
        domain_sid = str(cached.audit_result["metadata"]["domain_sid"])
        finding = self._find_rule(cached.audit_result, rule_id)
        norm_rule = str(finding["rule_id"])

        raw_objects: list[dict[str, Any]] = list(finding.get("affected_objects", []))
        if object_id is not None and object_id.strip():
            target_obj_id = object_id.strip()
            raw_objects = [
                obj for obj in raw_objects if str(obj.get("id", "")) == target_obj_id
            ]

        total_affected = len(raw_objects)
        page_slice = raw_objects[offset : offset + limit]

        rem = finding.get("remediation")
        remediation_summary: Optional[dict[str, Any]] = None
        if isinstance(rem, dict):
            remediation_summary = {
                "tier": rem.get("tier"),
                "breaking_change_risk": rem.get("breaking_change_risk"),
                "script_file": rem.get("script_file"),
                "rollback_file": rem.get("rollback_file"),
                "preview_command": rem.get("preview_command"),
            }

        response: dict[str, Any] = {
            "audit_id": cached.audit_result["metadata"]["audit_id"],
            "domain_sid": domain_sid,
            "rule_id": norm_rule,
            "rule_external_ref": build_external_ref(domain_sid, norm_rule),
            "title": finding["title"],
            "status": finding["status"],
            "severity": finding["severity"],
            "category": finding["category"],
            "mitre_attack": list(finding.get("mitre_attack", [])),
            "risk_contribution": finding.get("risk_contribution", 0.0),
            "executive_summary": finding.get("executive_summary", ""),
            "technical_details": finding.get("technical_details", ""),
            "remediation": remediation_summary,
            "total_affected": total_affected,
            "offset": offset,
            "limit": limit,
            "returned_count": 0,
            "has_more": False,
            "next_offset": None,
            "truncated_for_size": False,
            "affected_objects": [],
        }

        enriched_items: list[dict[str, Any]] = []
        truncated_for_size = False
        for obj in page_slice:
            obj_id = str(obj.get("id", ""))
            ext_ref = build_external_ref(domain_sid, norm_rule, obj_id or None)
            entry = {
                "id": obj_id,
                "display_name": obj.get("display_name"),
                "distinguished_name": obj.get("distinguished_name"),
                "object_type": obj.get("object_type"),
                "risk_tag": obj.get("risk_tag"),
                "external_ref": ext_ref,
                "evidence": _sanitize_evidence(obj.get("evidence", {})),
                "fact_store_status": None,
            }
            candidate_list = enriched_items + [entry]
            response["affected_objects"] = candidate_list
            response["returned_count"] = len(candidate_list)
            encoded_len = len(json.dumps(response, ensure_ascii=False).encode("utf-8"))
            if encoded_len > MAX_GET_FINDING_BYTES:
                truncated_for_size = True
                break
            enriched_items.append(entry)

        response["affected_objects"] = enriched_items
        returned = len(enriched_items)
        response["returned_count"] = returned
        response["truncated_for_size"] = truncated_for_size
        has_more = (offset + returned) < total_affected
        response["has_more"] = has_more
        response["next_offset"] = (offset + returned) if has_more else None
        return response
