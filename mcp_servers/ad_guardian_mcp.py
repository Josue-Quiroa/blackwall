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
- No shell execution or dynamic code evaluation (explicit argv arrays only).
- Explicit argv arrays with timeouts on every subprocess call.
- Strict target validation against PowerShell parameter injection.
- Fail-closed SHA-256 verification and path containment for PS 5.1+ scripts.
- Explicit UTF-8 STDIO framing for Windows compatibility.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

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
MAX_SCRIPT_FILE_BYTES = 512 * 1024  # 512 KB
MAX_GET_FINDING_BYTES = 256 * 1024  # 256 KB (< 1 MB StdioTransport limit)
MAX_REMEDIATION_RESPONSE_BYTES = 512 * 1024  # 512 KB serialized wire cap (< 1 MB STDIO)
MAX_EVIDENCE_FIELD_CHARS = 4000
MAX_TARGET_LENGTH = 253
MIN_TIMEOUT_SECONDS = 5
MAX_TIMEOUT_SECONDS = 600
DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_PAGE_LIMIT = 25
MAX_PAGE_LIMIT = 100
SOURCE_TOOL_NAME = "ad-guardian"
VALID_POC_ACTIONS: frozenset[str] = frozenset({"get", "attach"})

_SCRIPT_FILENAME_RE = re.compile(r"^(?:remediate|rollback)_AD-00[1-8]\.ps1$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")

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


def _sanitize_evidence(
    obj: Any,
    *,
    _depth: int = 0,
    _max_depth: int = 32,
    _seen: set[int] | None = None,
) -> Any:
    """Bound oversized, deeply nested, or cyclic evidence inside affected_objects."""
    if _depth > _max_depth:
        return "[max depth exceeded]"
    if isinstance(obj, str):
        return _truncate_text(obj)
    if isinstance(obj, (list, dict)):
        seen = set() if _seen is None else _seen
        obj_id = id(obj)
        if obj_id in seen:
            return "[circular reference]"
        seen.add(obj_id)
        try:
            if isinstance(obj, list):
                return [
                    _sanitize_evidence(
                        v, _depth=_depth + 1, _max_depth=_max_depth, _seen=seen
                    )
                    for v in obj
                ]
            return {
                _truncate_text(str(k)): _sanitize_evidence(
                    v, _depth=_depth + 1, _max_depth=_max_depth, _seen=seen
                )
                for k, v in obj.items()
            }
        finally:
            seen.discard(obj_id)
    return obj


def _validate_script_filename(filename: Any) -> str:
    if not isinstance(filename, str) or _has_control_chars(filename):
        raise ValidationError("Invalid remediation script filename")
    if "/" in filename or "\\" in filename or ".." in filename:
        raise ValidationError(f"Unsafe remediation script filename rejected: {filename!r}")
    if not _SCRIPT_FILENAME_RE.match(filename):
        raise ValidationError(f"Unexpected remediation script filename: {filename!r}")
    return filename


def _read_contained_bytes(base_dir: Path, filename: str, *, max_bytes: int = MAX_SCRIPT_FILE_BYTES) -> bytes:
    """Resolve filename strictly inside base_dir (blocks traversal and symlink escapes)."""
    base_resolved = base_dir.resolve(strict=True)
    candidate = base_resolved / filename
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise IntegrityError(f"Missing remediation artifact: {filename}") from exc
    if resolved.parent != base_resolved:
        raise IntegrityError(f"Path escape rejected for remediation artifact: {filename}")
    if not resolved.is_file():
        raise IntegrityError(f"Remediation artifact is not a regular file: {filename}")
    size = resolved.stat().st_size
    if size > max_bytes:
        raise IntegrityError(
            f"Remediation artifact '{filename}' exceeds max size ({max_bytes} bytes)"
        )
    try:
        return resolved.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"Failed to read remediation artifact: {filename}") from exc


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_and_verify_manifest(
    remediation_dir: Path,
    expected_manifest_sha256: Optional[str],
) -> Optional[dict[str, str]]:
    """Parse and cryptographically verify manifest.sha256 if present (fail-closed)."""
    manifest_path = remediation_dir / "manifest.sha256"
    if not manifest_path.exists() and not manifest_path.is_symlink():
        if expected_manifest_sha256 is not None:
            raise IntegrityError("Expected manifest.sha256 is missing from remediation_dir")
        return None

    raw_bytes = _read_contained_bytes(remediation_dir, "manifest.sha256")
    actual_manifest_hash = _sha256_hex(raw_bytes)
    if expected_manifest_sha256 is not None:
        if not isinstance(expected_manifest_sha256, str) or not _SHA256_HEX_RE.match(
            expected_manifest_sha256
        ):
            raise IntegrityError("Invalid expected manifest SHA-256 digest")
        if not hmac.compare_digest(actual_manifest_hash, expected_manifest_sha256.lower()):
            raise IntegrityError("manifest.sha256 SHA-256 mismatch")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError("manifest.sha256 is not valid UTF-8") from exc

    entries: dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        match = _MANIFEST_LINE_RE.match(line)
        if not match:
            raise IntegrityError(
                f"Malformed line {line_no} in manifest.sha256"
            )
        digest = match.group(1).lower()
        filename = match.group(2).strip()
        try:
            safe_name = _validate_script_filename(filename)
        except ValidationError as exc:
            raise IntegrityError(
                f"Unsafe filename in manifest.sha256 line {line_no}"
            ) from exc
        entries[safe_name] = digest
    return entries


def _load_verified_script_text(
    remediation_dir: Path,
    filename: str,
    expected_sha256: Optional[str],
    manifest_entries: Optional[dict[str, str]],
) -> str:
    """Validate filename, containment, manifest entry, and SHA-256 before returning text."""
    safe_name = _validate_script_filename(filename)
    if not isinstance(expected_sha256, str) or not _SHA256_HEX_RE.match(expected_sha256):
        raise IntegrityError(f"Missing or invalid expected SHA-256 for {safe_name}")
    raw = _read_contained_bytes(remediation_dir, safe_name)
    actual_hash = _sha256_hex(raw)
    if not hmac.compare_digest(actual_hash, expected_sha256.lower()):
        raise IntegrityError(f"SHA-256 mismatch for {safe_name}")
    if manifest_entries is not None:
        manifest_hash = manifest_entries.get(safe_name)
        if manifest_hash is None:
            raise IntegrityError(f"Artifact {safe_name} missing from manifest.sha256")
        if not hmac.compare_digest(actual_hash, manifest_hash):
            raise IntegrityError(f"Manifest SHA-256 mismatch for {safe_name}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"Artifact {safe_name} is not valid UTF-8") from exc


def _open_fact_store() -> Any:
    """Open the shared SQLite session FactStore resolved via get_facts_db_path()."""
    from pentestagent.store import FactStore, get_facts_db_path

    return FactStore(get_facts_db_path())


def _lookup_fact_status_map(domain_sid: str, rule_id: str) -> dict[str, dict[str, Any]]:
    """Best-effort FactStore lookup keyed by external_ref for get_finding enrichment."""
    try:
        store = _open_fact_store()
        rows = store.query_findings(source_tool=SOURCE_TOOL_NAME, limit=500)
    except Exception:
        return {}
    exact_ref = build_external_ref(domain_sid, rule_id)
    prefix = f"{exact_ref}:"
    status_map: dict[str, dict[str, Any]] = {}
    for row in rows:
        ref = row.external_ref or ""
        if ref == exact_ref or ref.startswith(prefix):
            status_map[ref] = {
                "finding_id": row.id,
                "verified": row.verified,
                "status": row.status,
            }
    return status_map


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


def _serialized_tool_response_bytes(payload: dict[str, Any]) -> int:
    """Measure the exact UTF-8 byte length of a JSON-RPC 2.0 tool response line."""
    envelope = {
        "jsonrpc": "2.0",
        "id": 0,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(
                        payload, ensure_ascii=False, separators=(",", ":")
                    ),
                }
            ]
        },
    }
    return (
        len(
            (
                json.dumps(envelope, ensure_ascii=False, separators=(",", ":")) + "\n"
            ).encode("utf-8")
        )
        + 256
    )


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

        fact_status_map = _lookup_fact_status_map(domain_sid, norm_rule)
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
                "fact_store_status": fact_status_map.get(ext_ref),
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

    def suggest_remediation(
        self,
        rule_id: str,
        *,
        audit_id: Optional[str] = None,
        include_scripts: bool = True,
    ) -> dict[str, Any]:
        """Return HITL remediation plan and SHA-256 verified PS 5.1+ scripts.

        Strictly read-only: NEVER executes PowerShell or any subprocess.
        """
        if not isinstance(include_scripts, bool):
            raise ValidationError("include_scripts must be a boolean")

        cached = self._get_cached(audit_id)
        finding = self._find_rule(cached.audit_result, rule_id)
        norm_rule = str(finding["rule_id"])
        plan = finding.get("remediation")

        base_response: dict[str, Any] = {
            "audit_id": cached.audit_result["metadata"]["audit_id"],
            "rule_id": norm_rule,
            "status": finding["status"],
            "severity": finding["severity"],
            "execution_performed": False,
            "requires_human_review": True,
            "scripts_included": False,
            "truncated_for_size": False,
            "integrity_verified": False,
        }

        if not isinstance(plan, dict):
            base_response["has_remediation"] = False
            base_response["remediation_plan"] = None
            base_response["warning"] = (
                f"No remediation plan generated for {norm_rule} (status={finding['status']})."
            )
            return base_response

        base_response["has_remediation"] = True
        base_response["remediation_plan"] = dict(plan)

        script_file = plan.get("script_file")
        rollback_file = plan.get("rollback_file")

        # Validate filenames up front even when remediation_dir is absent so unsafe
        # path values in untrusted audit JSON are always rejected fail-closed.
        if script_file is not None:
            _validate_script_filename(script_file)
        if rollback_file is not None:
            _validate_script_filename(rollback_file)

        if not include_scripts:
            base_response["warning"] = "Script text omitted (include_scripts=false)."
            return base_response

        if cached.remediation_dir is None or not cached.remediation_dir.is_dir():
            base_response["warning"] = (
                "remediation_dir is not available; returning plan metadata only."
            )
            return base_response

        expected_manifest_sha = cached.audit_result.get("remediation_manifest", {}).get(
            "manifest_sha256"
        )
        manifest_entries = _load_and_verify_manifest(
            cached.remediation_dir, expected_manifest_sha
        )

        remediate_content: Optional[str] = None
        rollback_content: Optional[str] = None
        if script_file is not None:
            remediate_content = _load_verified_script_text(
                cached.remediation_dir,
                script_file,
                plan.get("script_sha256"),
                manifest_entries,
            )
        if rollback_file is not None:
            rollback_content = _load_verified_script_text(
                cached.remediation_dir,
                rollback_file,
                plan.get("rollback_sha256"),
                manifest_entries,
            )

        base_response["scripts_included"] = (
            remediate_content is not None or rollback_content is not None
        )
        base_response["integrity_verified"] = True
        if remediate_content is not None:
            base_response["remediate_script_content"] = remediate_content
        if rollback_content is not None:
            base_response["rollback_script_content"] = rollback_content

        if (
            base_response["scripts_included"]
            and _serialized_tool_response_bytes(base_response)
            > MAX_REMEDIATION_RESPONSE_BYTES
        ):
            base_response.pop("remediate_script_content", None)
            base_response.pop("rollback_script_content", None)
            base_response["scripts_included"] = False
            base_response["truncated_for_size"] = True
            base_response["warning"] = (
                "Verified remediation/rollback script pair exceeded the 512 KB "
                "serialized STDIO response limit; script bodies omitted. Inspect "
                "the verified scripts locally in remediation_dir or retry with "
                "include_scripts=false."
            )
        return base_response

    def attach_poc(
        self,
        *,
        action: str,
        rule_id: str,
        audit_id: Optional[str] = None,
        object_id: Optional[str] = None,
        target: Optional[str] = None,
        verified: bool = True,
        status: Optional[str] = None,
        evidence_cmd: Optional[str] = None,
        evidence_output: Optional[str] = None,
    ) -> dict[str, Any]:
        """Query or promote ad-guardian findings in the shared SQLite FactStore."""
        if not isinstance(action, str) or action.strip().lower() not in VALID_POC_ACTIONS:
            raise ValidationError(f"action must be one of {sorted(VALID_POC_ACTIONS)}")
        norm_action = action.strip().lower()

        cached = self._get_cached(audit_id)
        metadata = cached.audit_result["metadata"]
        domain_sid = str(metadata["domain_sid"])
        domain_dns_root = str(metadata["domain_dns_root"])
        finding = self._find_rule(cached.audit_result, rule_id)
        norm_rule = str(finding["rule_id"])

        clean_obj_id = object_id.strip() if isinstance(object_id, str) and object_id.strip() else None
        canonical_ref = build_external_ref(domain_sid, norm_rule, clean_obj_id)
        store = _open_fact_store()

        if norm_action == "get":
            if clean_obj_id is not None:
                rows = store.query_findings(external_ref=canonical_ref, limit=50)
            else:
                prefix = f"{build_external_ref(domain_sid, norm_rule)}:"
                exact = build_external_ref(domain_sid, norm_rule)
                all_rows = store.query_findings(source_tool=SOURCE_TOOL_NAME, limit=500)
                rows = [
                    r
                    for r in all_rows
                    if (r.external_ref or "") == exact
                    or (r.external_ref or "").startswith(prefix)
                ]
            return {
                "audit_id": metadata["audit_id"],
                "rule_id": norm_rule,
                "external_ref": canonical_ref,
                "count": len(rows),
                "findings": [r.to_dict() for r in rows],
            }

        if not isinstance(verified, bool):
            raise ValidationError("verified must be a boolean")

        matched_obj: Optional[dict[str, Any]] = None
        if clean_obj_id is not None:
            for obj in finding.get("affected_objects", []):
                if str(obj.get("id", "")) == clean_obj_id:
                    matched_obj = obj
                    break
            if matched_obj is None:
                raise NotFoundError(
                    f"object_id '{clean_obj_id}' not found in {norm_rule} affected_objects"
                )

        if matched_obj is not None:
            display = str(matched_obj.get("display_name") or clean_obj_id)
            title = f"[{norm_rule}] {finding['title']} ({display})"
            obj_evidence = matched_obj.get("evidence")
            default_target = domain_dns_root
            if isinstance(obj_evidence, dict):
                host_val = obj_evidence.get("hostname") or obj_evidence.get("dns_host_name")
                if isinstance(host_val, str) and host_val.strip():
                    default_target = host_val.strip()
        else:
            title = f"[{norm_rule}] {finding['title']}"
            default_target = domain_dns_root

        resolved_target = (
            target.strip()
            if isinstance(target, str) and target.strip()
            else default_target
        )
        resolved_status = (
            status.strip().lower()
            if isinstance(status, str) and status.strip()
            else ("confirmed" if verified else "open")
        )

        try:
            rec = store.upsert_finding(
                title=title,
                severity=str(finding["severity"]),
                target=resolved_target,
                status=resolved_status,
                verified=verified,
                evidence_cmd=evidence_cmd,
                evidence_output=evidence_output,
                source_tool=SOURCE_TOOL_NAME,
                external_ref=canonical_ref,
            )
        except ValueError as exc:
            raise ValidationError(str(exc)) from exc

        return {
            "audit_id": metadata["audit_id"],
            "rule_id": norm_rule,
            "external_ref": canonical_ref,
            "finding": rec.to_dict(),
        }


def get_tool_definitions() -> list[dict[str, Any]]:
    """Return MCP tool descriptors for the exact 5 bounded ad-guardian tools."""
    return [
        {
            "name": "adg_run_audit",
            "description": (
                "Run or load a strictly read-only ad-guardian Active Directory audit. "
                "Provide exactly one of audit_result_path, snapshot_path, or target."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "audit_result_path": {
                        "type": "string",
                        "description": "Path to a pre-generated audit_result.json (Schema v1.0.0).",
                    },
                    "snapshot_path": {
                        "type": "string",
                        "description": "Path to a collector snapshot.json to evaluate via ad-guardian-engine.",
                    },
                    "target": {
                        "type": "string",
                        "description": "In-scope DC IP or DNS hostname for read-only ADSI collection + engine.",
                    },
                    "remediation_dir": {
                        "type": "string",
                        "description": "Optional directory containing remediate_/rollback_ .ps1 and manifest.sha256.",
                    },
                    "language": {
                        "type": "string",
                        "enum": ["es", "en"],
                        "description": "Output language for engine mode (default: es).",
                    },
                    "query_all_dcs": {
                        "type": "boolean",
                        "description": "Query all DCs for lastLogon in live target mode (default: false).",
                    },
                    "timeout_seconds": {
                        "type": "integer",
                        "description": "Subprocess timeout in seconds (5..600, default: 60).",
                    },
                },
                "required": [],
            },
        },
        {
            "name": "adg_list_findings",
            "description": (
                "List compact summaries of AD-001..AD-008 findings from a cached audit "
                "filtered by status, severity, or rule_id."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "audit_id": {"type": "string", "description": "Cached audit ID (defaults to latest)."},
                    "status": {
                        "type": "string",
                        "enum": ["fail", "pass", "indeterminate", "all"],
                        "description": "Filter by rule status (default: fail).",
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "description": "Filter by finding severity.",
                    },
                    "rule_id": {
                        "type": "string",
                        "enum": list(RULE_IDS),
                        "description": "Filter by specific rule ID.",
                    },
                },
                "required": [],
            },
        },
        {
            "name": "adg_get_finding",
            "description": (
                "Get detailed metadata and paginated affected_objects for a rule "
                "(AD-001..AD-008), enriched with canonical external_ref and FactStore status."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "enum": list(RULE_IDS),
                        "description": "Rule ID to inspect (AD-001..AD-008).",
                    },
                    "audit_id": {"type": "string", "description": "Cached audit ID (defaults to latest)."},
                    "object_id": {
                        "type": "string",
                        "description": "Optional exact affected object ID filter.",
                    },
                    "offset": {"type": "integer", "description": "Pagination offset >= 0 (default: 0)."},
                    "limit": {"type": "integer", "description": "Pagination limit 1..100 (default: 25)."},
                },
                "required": ["rule_id"],
            },
        },
        {
            "name": "adg_suggest_remediation",
            "description": (
                "Return HITL RemediationPlan and SHA-256 verified PowerShell 5.1+ "
                "remediation/rollback script text for human review. NEVER executes scripts."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "enum": list(RULE_IDS),
                        "description": "Rule ID (AD-001..AD-008).",
                    },
                    "audit_id": {"type": "string", "description": "Cached audit ID (defaults to latest)."},
                    "include_scripts": {
                        "type": "boolean",
                        "description": "Include verified .ps1 script text if available (default: true).",
                    },
                },
                "required": ["rule_id"],
            },
        },
        {
            "name": "adg_attach_poc",
            "description": (
                "Query ('get') or promote ('attach') ad-guardian findings in the shared "
                "SQLite FactStore via canonical findings.external_ref. verified=true requires evidence."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["get", "attach"],
                        "description": "Operation: query existing rows or upsert finding.",
                    },
                    "rule_id": {
                        "type": "string",
                        "enum": list(RULE_IDS),
                        "description": "Rule ID (AD-001..AD-008).",
                    },
                    "audit_id": {"type": "string", "description": "Cached audit ID (defaults to latest)."},
                    "object_id": {
                        "type": "string",
                        "description": "Affected object ID for per-object external_ref (omit for domain-level).",
                    },
                    "target": {
                        "type": "string",
                        "description": "Optional target override (validated by Blackwall scope gate).",
                    },
                    "verified": {
                        "type": "boolean",
                        "description": "Mark verified=true only when backed by evidence (default: true).",
                    },
                    "status": {
                        "type": "string",
                        "description": "Finding status (default: confirmed if verified else open).",
                    },
                    "evidence_cmd": {"type": "string", "description": "Command executed to verify finding."},
                    "evidence_output": {"type": "string", "description": "Output confirming finding."},
                },
                "required": ["action", "rule_id"],
            },
        },
    ]


class AdGuardianMCPServer:
    """Minimal JSON-RPC 2.0 STDIO dispatcher for the 5 ad-guardian tools."""

    def __init__(self, service: Optional[AdGuardianService] = None) -> None:
        self.service = service if service is not None else AdGuardianService()
        self._tool_list = get_tool_definitions()

    def dispatch_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ValidationError("Tool arguments must be a JSON object")

        if name == "adg_run_audit":
            return self.service.run_audit(
                audit_result_path=arguments.get("audit_result_path"),
                snapshot_path=arguments.get("snapshot_path"),
                target=arguments.get("target"),
                remediation_dir=arguments.get("remediation_dir"),
                language=arguments.get("language", "es"),
                query_all_dcs=arguments.get("query_all_dcs", False),
                timeout_seconds=arguments.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS),
            )
        if name == "adg_list_findings":
            return self.service.list_findings(
                audit_id=arguments.get("audit_id"),
                status=arguments.get("status", "fail"),
                severity=arguments.get("severity"),
                rule_id=arguments.get("rule_id"),
            )
        if name == "adg_get_finding":
            if "rule_id" not in arguments:
                raise ValidationError("Missing required parameter: rule_id")
            return self.service.get_finding(
                arguments["rule_id"],
                audit_id=arguments.get("audit_id"),
                object_id=arguments.get("object_id"),
                offset=arguments.get("offset", 0),
                limit=arguments.get("limit", DEFAULT_PAGE_LIMIT),
            )
        if name == "adg_suggest_remediation":
            if "rule_id" not in arguments:
                raise ValidationError("Missing required parameter: rule_id")
            return self.service.suggest_remediation(
                arguments["rule_id"],
                audit_id=arguments.get("audit_id"),
                include_scripts=arguments.get("include_scripts", True),
            )
        if name == "adg_attach_poc":
            if "action" not in arguments or "rule_id" not in arguments:
                raise ValidationError("Missing required parameters: action and rule_id")
            return self.service.attach_poc(
                action=arguments["action"],
                rule_id=arguments["rule_id"],
                audit_id=arguments.get("audit_id"),
                object_id=arguments.get("object_id"),
                target=arguments.get("target"),
                verified=arguments.get("verified", True),
                status=arguments.get("status"),
                evidence_cmd=arguments.get("evidence_cmd"),
                evidence_output=arguments.get("evidence_output"),
            )
        raise ValidationError(f"Unknown tool: {name}")

    def handle_request(self, request: dict[str, Any]) -> Optional[dict[str, Any]]:
        req_id = request.get("id")
        method = request.get("method")

        if method == "notifications/initialized":
            return None

        if req_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ad-guardian-mcp", "version": "1.0.0"},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self._tool_list},
            }

        if method == "tools/call":
            raw_params = request.get("params")
            if raw_params is None:
                params: dict[str, Any] = {}
            elif not isinstance(raw_params, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "params must be a JSON object"},
                }
            else:
                params = raw_params
            tool_name = params.get("name")
            raw_arguments = params.get("arguments")
            arguments: Any = {} if raw_arguments is None else raw_arguments
            if not isinstance(tool_name, str) or not tool_name:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Missing tool name"},
                }
            try:
                payload = self.dispatch_tool(tool_name, arguments)
            except AdGuardianError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
                }
            except Exception as exc:
                sys.stderr.write(f"[ad-guardian-mcp] Unexpected error: {type(exc).__name__}\n")
                sys.stderr.flush()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": "Internal ad-guardian MCP error"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                        }
                    ]
                },
            }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def _configure_utf8_stdio() -> tuple[Any, Any]:
    """Ensure explicit UTF-8 encoding on stdin/stdout (avoids Windows cp1252 issues)."""
    stdin = sys.stdin
    stdout = sys.stdout
    reconf_in = getattr(stdin, "reconfigure", None)
    if callable(reconf_in):
        reconf_in(encoding="utf-8", errors="replace")
    elif hasattr(stdin, "buffer"):
        stdin = io.TextIOWrapper(stdin.buffer, encoding="utf-8", errors="replace")

    reconf_out = getattr(stdout, "reconfigure", None)
    if callable(reconf_out):
        reconf_out(encoding="utf-8", errors="replace", newline="\n")
    elif hasattr(stdout, "buffer"):
        stdout = io.TextIOWrapper(
            stdout.buffer, encoding="utf-8", errors="replace", newline="\n"
        )
    return stdin, stdout


def main() -> None:
    """Run the JSON-RPC 2.0 newline-delimited STDIO server loop."""
    stdin, stdout = _configure_utf8_stdio()
    server = AdGuardianMCPServer()

    for line in stdin:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            request = json.loads(stripped)
        except json.JSONDecodeError:
            error_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            try:
                stdout.write(json.dumps(error_resp, separators=(",", ":")) + "\n")
                stdout.flush()
            except (BrokenPipeError, OSError):
                break
            continue

        if not isinstance(request, dict):
            continue

        response = server.handle_request(request)
        if response is not None:
            try:
                stdout.write(
                    json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n"
                )
                stdout.flush()
            except (BrokenPipeError, OSError):
                break


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
