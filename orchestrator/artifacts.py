"""Artifact offloading middleware and safe excavation tools for Blackwall Phase 2.

Intercepts oversized tool outputs, persists sanitized UTF-8 logs safely inside
``<workspace>/campaigns/<campaign_id>/artifacts/<task_id>/``, records metadata
in ``OrchestratorDB`` (Phase 1 ``artifacts`` table), and exposes bounded,
path-confined read/search helpers (``grep_artifact``, ``read_artifact_lines``).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

from pydantic import ValidationError

from pentestagent.store.sqlite_store import redact_secrets_in_text

from .contracts import ArtifactRecord
from .db import OrchestratorDB

if TYPE_CHECKING:
    from pentestagent.tools.registry import Tool

WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_DOT_RE = re.compile(r"\.{2,}")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?")
_ANSI_CSI_FULL_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_ESC_TWO_RE = re.compile(r"\x1b[@-Z\\-_]")
_ANSI_CSI_PARTIAL_RE = re.compile(r"\x1b\[[0-?]*[ -/]*")
_EXIT_CODE_RE = re.compile(r"^Exit Code:\s*(-?\d+)\s*$", re.MULTILINE)
_DISALLOWED_ID_CHARS: tuple[str, ...] = ("/", "\\", ":", "\x00", "..")
_GREP_CHUNK_SIZE = 65536
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ArtifactPolicy:
    """Configurable thresholds and safety limits for artifact handling."""

    max_inline_chars: int = 3500
    max_inline_lines: int = 80
    head_lines: int = 25
    tail_lines: int = 35
    preview_max_line_chars: int = 240
    max_preview_chars: int = 3500
    grep_max_matches_default: int = 40
    grep_max_matches_cap: int = 100
    grep_max_pattern_chars: int = 256
    grep_max_line_chars: int = 300
    grep_max_response_chars: int = 8000
    grep_timeout_sec: float = 2.0
    read_max_lines: int = 120
    read_max_line_chars: int = 500
    read_max_response_chars: int = 12000
    persist_below_threshold: bool = False
    redact_secrets: bool = True
    exempt_tools: frozenset[str] = frozenset(
        {"grep_artifact", "read_artifact_lines"}
    )
    structured_json_tools: frozenset[str] = frozenset({"query_facts"})
    structured_json_max_inline_chars: int = 12000


@dataclass(frozen=True)
class ArtifactProcessResult:
    """Structured outcome returned by ``ArtifactMiddleware.process_output``."""

    text: str
    offloaded: bool
    artifact: Optional[ArtifactRecord]
    byte_size: int
    line_count: int
    was_truncated: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert this result into a JSON-serializable dictionary."""
        return {
            "text": self.text,
            "offloaded": self.offloaded,
            "artifact_id": self.artifact.id if self.artifact is not None else None,
            "file_path": (
                self.artifact.file_path if self.artifact is not None else None
            ),
            "byte_size": self.byte_size,
            "line_count": self.line_count,
            "was_truncated": self.was_truncated,
        }


def sanitize_filename_segment(
    value: str,
    *,
    fallback: str = "tool",
    max_length: int = 64,
) -> str:
    """Sanitize a filename segment for Windows and POSIX safety."""
    if not isinstance(value, str):
        value = str(value)
    if max_length < 1:
        raise ValueError("max_length must be >= 1")

    cleaned = value.replace("\x00", "")
    cleaned = _SAFE_SEGMENT_RE.sub("_", cleaned)
    cleaned = _MULTI_DOT_RE.sub("_", cleaned)
    cleaned = cleaned.strip("._")
    if not cleaned:
        cleaned = fallback

    stem = cleaned.split(".", 1)[0].upper()
    if stem in WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"

    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length].rstrip("._") or fallback[:max_length]
    return cleaned


def _normalize_tool_name_for_record(tool_name: str) -> str:
    """Return a non-blank 1..100 char string suitable for ``ArtifactRecord``."""
    raw = str(tool_name) if not isinstance(tool_name, str) else tool_name
    cleaned = raw.replace("\x00", "").strip()
    if not cleaned:
        return "unknown_tool"
    return cleaned[:100]


def _validate_identifier(value: str, name: str) -> str:
    """Reject traversal, separators, colons, or null bytes in campaign/task IDs."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if any(tok in value for tok in _DISALLOWED_ID_CHARS):
        raise ValueError(f"{name} contains disallowed path characters: {value!r}")
    return value


def sanitize_output_text(
    raw: str | bytes | bytearray | None,
    *,
    redact_secrets: bool = True,
) -> str:
    """Decode/clean hostile output text, strip ANSI/nulls, and optionally redact secrets."""
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8", errors="replace")
    elif isinstance(raw, str):
        # Scrub isolated UTF-16 surrogates so downstream UTF-8 encoding/JSON never fail.
        text = raw.encode("utf-8", errors="replace").decode("utf-8", errors="replace")
    else:
        text = str(raw).encode("utf-8", errors="replace").decode(
            "utf-8", errors="replace"
        )

    if not text:
        return ""

    text = text.replace("\x00", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    if "\x1b" in text:
        text = _ANSI_OSC_RE.sub("", text)
        text = _ANSI_CSI_FULL_RE.sub("", text)
        text = _ANSI_ESC_TWO_RE.sub("", text)
        text = _ANSI_CSI_PARTIAL_RE.sub("", text)
        text = text.replace("\x1b", "")

    if redact_secrets:
        text = redact_secrets_in_text(text)

    return text


def _count_lines(text: str) -> int:
    """Count lines consistently with ``newline='\\n'`` streaming iteration."""
    if not text:
        return 0
    count = text.count("\n")
    return count if text.endswith("\n") else count + 1


def _split_lines_exact(text: str) -> list[str]:
    """Split text into logical lines matching ``_count_lines``."""
    if not text:
        return []
    if text.endswith("\n"):
        return text[:-1].split("\n")
    return text.split("\n")


def _clip_line(line: str, max_chars: int) -> str:
    """Clip an individual line to at most ``max_chars`` characters."""
    if max_chars <= 0:
        return ""
    if len(line) <= max_chars:
        return line
    suffix = "...[line truncated]"
    if max_chars <= len(suffix):
        return line[:max_chars]
    return line[: max_chars - len(suffix)] + suffix


def _clip_match_snippet(line: str, start: int, end: int, max_chars: int) -> str:
    """Return a snippet of ``line`` centered around ``[start:end]`` within ``max_chars``."""
    if len(line) <= max_chars:
        return line
    if max_chars <= 10:
        return line[:max_chars]
    match_len = max(1, end - start)
    budget = max_chars - 6  # room for leading/trailing "..."
    if match_len >= budget:
        left = start
        right = min(len(line), start + budget)
    else:
        pad = (budget - match_len) // 2
        left = max(0, start - pad)
        right = min(len(line), left + budget)
        if right == len(line):
            left = max(0, right - budget)
    prefix = "..." if left > 0 else ""
    suffix = "..." if right < len(line) else ""
    return f"{prefix}{line[left:right]}{suffix}"


def _json_fallback_serializer(obj: Any) -> str:
    return repr(obj)


def compute_command_hash(tool_name: str, arguments: Any) -> str:
    """Compute a deterministic lowercase SHA-256 hex digest for a tool invocation."""
    try:
        args_payload = json.dumps(
            arguments,
            sort_keys=True,
            ensure_ascii=False,
            default=_json_fallback_serializer,
        )
    except Exception:
        args_payload = repr(arguments)
    canonical = f"{tool_name}\n{args_payload}".encode("utf-8", errors="replace")
    return hashlib.sha256(canonical).hexdigest()


def extract_exit_code(
    output: str,
    *,
    success: bool = True,
    explicit_exit_code: Optional[int] = None,
) -> int:
    """Extract an integer exit code from explicit value, terminal header, or success."""
    if (
        explicit_exit_code is not None
        and not isinstance(explicit_exit_code, bool)
        and isinstance(explicit_exit_code, int)
    ):
        return explicit_exit_code
    if isinstance(output, str) and output:
        match = _EXIT_CODE_RE.search(output[:512])
        if match is not None:
            return int(match.group(1))
    return 0 if success else 1


def _atomic_write_bytes(target_path: Path, data: bytes) -> None:
    """Write ``data`` atomically inside ``target_path.parent`` with deterministic cleanup."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f"{target_path.name}.",
        suffix=".tmp",
        dir=target_path.parent,
    )
    fd_handed_off = False
    try:
        fh = os.fdopen(fd, "wb")
        fd_handed_off = True
        with fh:
            fh.write(data)
        os.replace(tmp_name, target_path)
    except BaseException:
        if not fd_handed_off:
            os.close(fd)
        try:
            os.unlink(tmp_name)
        except OSError as unlink_exc:
            logger.debug(
                "Failed to remove temporary artifact file %s: %s",
                tmp_name,
                unlink_exc,
            )
        raise


def _error_payload(error_code: str, message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "error_code": error_code,
        "error": message,
    }


def _json_len(payload: dict[str, Any]) -> int:
    return len(json.dumps(payload, ensure_ascii=False))


class ArtifactStore:
    """Persists sanitized tool artifacts on disk with metadata in ``OrchestratorDB``."""

    def __init__(
        self,
        db: OrchestratorDB,
        workspace_dir: Path | str,
        *,
        policy: Optional[ArtifactPolicy] = None,
    ) -> None:
        self.db = db
        self.workspace_dir = Path(workspace_dir).resolve()
        self.policy = policy if policy is not None else ArtifactPolicy()

    def campaign_artifacts_dir(self, campaign_id: str) -> Path:
        """Return the resolved root directory confining all artifacts for a campaign."""
        safe_campaign = _validate_identifier(campaign_id, "campaign_id")
        return (self.workspace_dir / "campaigns" / safe_campaign / "artifacts").resolve()

    def _resolve_confined_artifact_path(
        self,
        artifact_id: str,
        *,
        expected_campaign_id: Optional[str] = None,
    ) -> tuple[Optional[ArtifactRecord], Optional[Path], Optional[dict[str, Any]]]:
        """Resolve an artifact strictly via SQLite and enforce campaign confinement."""
        if not isinstance(artifact_id, str) or not artifact_id.strip():
            return (
                None,
                None,
                _error_payload(
                    "invalid_artifact_id", "artifact_id must be a non-empty string"
                ),
            )

        try:
            record = self.db.get_artifact(artifact_id)
        except (ValidationError, ValueError) as exc:
            return (
                None,
                None,
                _error_payload(
                    "path_confinement_violation",
                    f"Corrupt artifact metadata in database: {exc}",
                ),
            )
        if record is None:
            return (
                None,
                None,
                _error_payload(
                    "artifact_not_found", f"Artifact {artifact_id!r} not found"
                ),
            )

        if (
            expected_campaign_id is not None
            and record.campaign_id != expected_campaign_id
        ):
            return (
                None,
                None,
                _error_payload(
                    "artifact_not_found", f"Artifact {artifact_id!r} not found"
                ),
            )

        try:
            base_dir = self.campaign_artifacts_dir(record.campaign_id)
        except ValueError as exc:
            return (
                None,
                None,
                _error_payload("path_confinement_violation", str(exc)),
            )

        raw_path = record.file_path
        if not raw_path or "\x00" in raw_path:
            return (
                None,
                None,
                _error_payload(
                    "path_confinement_violation",
                    "Artifact file_path is empty or contains null bytes",
                ),
            )

        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = self.workspace_dir / candidate

        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            return (
                None,
                None,
                _error_payload(
                    "path_confinement_violation",
                    f"Failed to resolve artifact path: {exc}",
                ),
            )

        if not resolved.is_relative_to(base_dir):
            return (
                None,
                None,
                _error_payload(
                    "path_confinement_violation",
                    "Resolved artifact path escapes campaign artifacts directory",
                ),
            )

        if not resolved.is_file():
            return (
                None,
                None,
                _error_payload(
                    "artifact_file_missing",
                    f"Artifact file for {artifact_id!r} is missing on disk",
                ),
            )

        return record, resolved, None

    def save_artifact(
        self,
        *,
        campaign_id: str,
        task_id: str,
        step_number: int,
        tool_name: str,
        command_hash: str,
        exit_code: int,
        raw_output: str | bytes | bytearray | None,
        sanitized_text: Optional[str] = None,
    ) -> tuple[ArtifactRecord, str]:
        """Sanitize, atomically persist on disk, and record metadata in SQLite."""
        safe_campaign = _validate_identifier(campaign_id, "campaign_id")
        safe_task = _validate_identifier(task_id, "task_id")
        if isinstance(step_number, bool) or not isinstance(step_number, int) or step_number < 0:
            raise ValueError("step_number must be a non-negative integer")
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise ValueError("exit_code must be an integer")

        clean_text = (
            sanitized_text
            if sanitized_text is not None
            else sanitize_output_text(
                raw_output, redact_secrets=self.policy.redact_secrets
            )
        )
        encoded = clean_text.encode("utf-8", errors="replace")
        sha256_digest = hashlib.sha256(encoded).hexdigest()
        byte_size = len(encoded)
        line_count = _count_lines(clean_text)

        base_dir = self.campaign_artifacts_dir(safe_campaign)
        task_dir = (base_dir / safe_task).resolve()
        if not task_dir.is_relative_to(base_dir):
            raise ValueError("Task artifacts directory escapes campaign root")
        task_dir.mkdir(parents=True, exist_ok=True)

        safe_tool = sanitize_filename_segment(tool_name, fallback="tool", max_length=64)
        art_id = f"art-{uuid.uuid4().hex}"
        target_path = task_dir / f"{step_number}_{safe_tool}.log"
        if target_path.exists():
            target_path = task_dir / f"{step_number}_{safe_tool}_{art_id[-8:]}.log"

        resolved_target = target_path.resolve(strict=False)
        if not resolved_target.is_relative_to(base_dir):
            raise ValueError("Target artifact file path escapes campaign root")

        _atomic_write_bytes(resolved_target, encoded)

        rel_posix = resolved_target.relative_to(self.workspace_dir).as_posix()
        record = ArtifactRecord(
            id=art_id,
            campaign_id=safe_campaign,
            task_id=safe_task,
            step_number=step_number,
            tool_name=_normalize_tool_name_for_record(tool_name),
            command_hash=command_hash,
            exit_code=exit_code,
            file_path=rel_posix,
            byte_size=byte_size,
            line_count=line_count,
            sha256=sha256_digest,
        )
        persisted = self.db.record_artifact(record)
        return persisted, clean_text

    def build_preview(self, *, artifact: ArtifactRecord, text: str) -> str:
        """Build a bounded, deterministic preview containing head, omission marker, tail, and hint."""
        policy = self.policy
        lines = _split_lines_exact(text)
        total_lines = len(lines)

        head_n = min(policy.head_lines, total_lines)
        remaining = max(0, total_lines - head_n)
        tail_n = min(policy.tail_lines, remaining)
        omitted_lines = max(0, total_lines - head_n - tail_n)

        header = (
            f"[artifact_offloaded] artifact_id={artifact.id} "
            f"tool={artifact.tool_name} exit_code={artifact.exit_code} "
            f"lines={artifact.line_count} bytes={artifact.byte_size}"
        )
        hint = (
            f"Use grep_artifact(artifact_id='{artifact.id}', pattern='...') "
            f"or read_artifact_lines(artifact_id='{artifact.id}', start_line=1, end_line=120)."
        )

        head_clipped = [
            _clip_line(line, policy.preview_max_line_chars) for line in lines[:head_n]
        ]
        tail_clipped = (
            [
                _clip_line(line, policy.preview_max_line_chars)
                for line in lines[total_lines - tail_n :]
            ]
            if tail_n > 0
            else []
        )

        def _render(h_lines: list[str], t_lines: list[str], omitted: int, truncated_flag: bool) -> str:
            parts: list[str] = [header]
            if h_lines:
                parts.append("--- head ---")
                parts.extend(h_lines)
            marker_suffix = " (preview clipped to char budget)" if truncated_flag else ""
            parts.append(f"... [{omitted} lines omitted{marker_suffix}] ...")
            if t_lines:
                parts.append("--- tail ---")
                parts.extend(t_lines)
            parts.append(hint)
            return "\n".join(parts)

        preview = _render(head_clipped, tail_clipped, omitted_lines, truncated_flag=False)
        if len(preview) <= policy.max_preview_chars:
            return preview

        # Iteratively trim longest head/tail sections while preserving header, marker, and hint.
        h_cur = list(head_clipped)
        t_cur = list(tail_clipped)
        while len(preview) > policy.max_preview_chars and (h_cur or t_cur):
            if len(h_cur) >= len(t_cur) and h_cur:
                h_cur.pop()
            elif t_cur:
                t_cur.pop(0)
            omitted_now = max(0, total_lines - len(h_cur) - len(t_cur))
            preview = _render(h_cur, t_cur, omitted_now, truncated_flag=True)

        if len(preview) <= policy.max_preview_chars:
            return preview

        # Final hard ceiling: keep compact header, omission marker, and hint.
        compact = f"{header}\n... [{total_lines} lines omitted (preview clipped)] ...\n{hint}"
        if len(compact) <= policy.max_preview_chars:
            return compact
        return compact[: policy.max_preview_chars]

    def grep_artifact(
        self,
        artifact_id: str,
        pattern: str,
        max_matches: int = 40,
        fixed_string: bool = False,
        *,
        expected_campaign_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Search an offloaded artifact safely by ID with confinement and bounds."""
        policy = self.policy
        if not isinstance(pattern, str) or not pattern:
            return _error_payload(
                "invalid_pattern", "pattern must be a non-empty string"
            )
        if len(pattern) > policy.grep_max_pattern_chars:
            return _error_payload(
                "invalid_pattern",
                f"pattern exceeds max length of {policy.grep_max_pattern_chars} characters",
            )
        if (
            isinstance(max_matches, bool)
            or not isinstance(max_matches, int)
            or max_matches < 1
        ):
            return _error_payload(
                "invalid_max_matches", "max_matches must be a positive integer"
            )
        effective_max = min(max_matches, policy.grep_max_matches_cap)

        if fixed_string:
            compiled: Optional[re.Pattern[str]] = None
        else:
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                return _error_payload("invalid_regex", f"Invalid regex pattern: {exc}")

        record, resolved, err = self._resolve_confined_artifact_path(
            artifact_id, expected_campaign_id=expected_campaign_id
        )
        if err is not None or record is None or resolved is None:
            return err or _error_payload("artifact_not_found", "Artifact unavailable")

        matches: list[dict[str, Any]] = []
        total_lines = 0
        truncated = False
        timed_out = False
        deadline = time.monotonic() + policy.grep_timeout_sec
        overlap = min(max(256, len(pattern) * 2), _GREP_CHUNK_SIZE // 2)

        def _find_in_line(line: str) -> Optional[tuple[int, int]]:
            nonlocal timed_out
            if len(line) <= _GREP_CHUNK_SIZE:
                if fixed_string or compiled is None:
                    idx = line.find(pattern)
                    return None if idx < 0 else (idx, idx + len(pattern))
                m = compiled.search(line)
                return None if m is None else m.span()

            step = _GREP_CHUNK_SIZE - overlap
            pos = 0
            line_len = len(line)
            while pos < line_len:
                if time.monotonic() > deadline:
                    timed_out = True
                    return None
                chunk = line[pos : pos + _GREP_CHUNK_SIZE]
                if fixed_string or compiled is None:
                    idx = chunk.find(pattern)
                    if idx >= 0:
                        return (pos + idx, pos + idx + len(pattern))
                else:
                    m = compiled.search(chunk)
                    if m is not None:
                        return (pos + m.start(), pos + m.end())
                if pos + _GREP_CHUNK_SIZE >= line_len:
                    break
                pos += step
            return None

        try:
            with open(
                resolved, "r", encoding="utf-8", errors="replace", newline="\n"
            ) as fh:
                for lineno, raw_line in enumerate(fh, start=1):
                    total_lines = lineno
                    if time.monotonic() > deadline:
                        timed_out = True
                        truncated = True
                        break
                    line = raw_line.rstrip("\n")
                    span = _find_in_line(line)
                    if timed_out:
                        truncated = True
                        break
                    if span is None:
                        continue

                    if len(matches) >= effective_max:
                        truncated = True
                        continue

                    snippet = _clip_match_snippet(
                        line, span[0], span[1], policy.grep_max_line_chars
                    )
                    entry = {"line": lineno, "text": snippet}
                    candidate_payload: dict[str, Any] = {
                        "ok": True,
                        "artifact_id": record.id,
                        "pattern": pattern,
                        "fixed_string": bool(fixed_string),
                        "matches": [*matches, entry],
                        "match_count": len(matches) + 1,
                        "total_lines": total_lines,
                        "truncated": True,
                    }
                    if _json_len(candidate_payload) > policy.grep_max_response_chars:
                        truncated = True
                        continue
                    matches.append(entry)
        except OSError as exc:
            return _error_payload("io_error", f"Failed reading artifact: {exc}")

        payload: dict[str, Any] = {
            "ok": True,
            "artifact_id": record.id,
            "pattern": pattern,
            "fixed_string": bool(fixed_string),
            "matches": matches,
            "match_count": len(matches),
            "total_lines": total_lines,
            "truncated": truncated,
        }
        if timed_out:
            payload["timed_out"] = True

        # Guarantee strict serialized ceiling even for pathological escaped patterns.
        if _json_len(payload) > policy.grep_max_response_chars:
            payload["truncated"] = True
            while matches and _json_len(payload) > policy.grep_max_response_chars:
                matches.pop()
                payload["match_count"] = len(matches)
            if _json_len(payload) > policy.grep_max_response_chars:
                payload["pattern"] = pattern[: max(0, len(pattern) // 2)]
                while (
                    payload["pattern"]
                    and _json_len(payload) > policy.grep_max_response_chars
                ):
                    payload["pattern"] = payload["pattern"][:-8]
        return payload

    def read_artifact_lines(
        self,
        artifact_id: str,
        start_line: int,
        end_line: int,
        *,
        expected_campaign_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Read a bounded, numbered slice of lines from a confined artifact."""
        policy = self.policy
        if (
            isinstance(start_line, bool)
            or not isinstance(start_line, int)
            or isinstance(end_line, bool)
            or not isinstance(end_line, int)
        ):
            return _error_payload(
                "invalid_range", "start_line and end_line must be integers"
            )
        if start_line < 1 or end_line < start_line:
            return _error_payload(
                "invalid_range",
                "Require start_line >= 1 and end_line >= start_line",
            )

        record, resolved, err = self._resolve_confined_artifact_path(
            artifact_id, expected_campaign_id=expected_campaign_id
        )
        if err is not None or record is None or resolved is None:
            return err or _error_payload("artifact_not_found", "Artifact unavailable")

        max_end = start_line + policy.read_max_lines - 1
        effective_end = min(end_line, max_end)
        clamped = effective_end < end_line

        lines_out: list[str] = []
        total_lines = 0
        truncated = False
        char_budget_hit = False

        try:
            with open(
                resolved, "r", encoding="utf-8", errors="replace", newline="\n"
            ) as fh:
                for lineno, raw_line in enumerate(fh, start=1):
                    total_lines = lineno
                    if lineno < start_line or lineno > effective_end or char_budget_hit:
                        continue
                    content = _clip_line(
                        raw_line.rstrip("\n"), policy.read_max_line_chars
                    )
                    formatted = f"{lineno}: {content}"
                    candidate_payload: dict[str, Any] = {
                        "ok": True,
                        "artifact_id": record.id,
                        "start_line": start_line,
                        "end_line": effective_end,
                        "total_lines": total_lines,
                        "returned_lines": len(lines_out) + 1,
                        "clamped": clamped,
                        "truncated": True,
                        "has_more": True,
                        "lines": [*lines_out, formatted],
                    }
                    if _json_len(candidate_payload) > policy.read_max_response_chars:
                        truncated = True
                        char_budget_hit = True
                        continue
                    lines_out.append(formatted)
        except OSError as exc:
            return _error_payload("io_error", f"Failed reading artifact: {exc}")

        last_returned = start_line + len(lines_out) - 1 if lines_out else start_line - 1
        has_more = total_lines > max(0, last_returned) and (
            len(lines_out) > 0 or start_line <= total_lines
        )
        payload: dict[str, Any] = {
            "ok": True,
            "artifact_id": record.id,
            "start_line": start_line,
            "end_line": effective_end,
            "total_lines": total_lines,
            "returned_lines": len(lines_out),
            "clamped": clamped,
            "truncated": truncated or clamped,
            "has_more": has_more,
            "lines": lines_out,
        }
        if _json_len(payload) > policy.read_max_response_chars:
            payload["truncated"] = True
            while lines_out and _json_len(payload) > policy.read_max_response_chars:
                lines_out.pop()
                payload["returned_lines"] = len(lines_out)
        return payload


class ArtifactMiddleware:
    """Task-scoped middleware that offloads oversized tool outputs to ``ArtifactStore``."""

    def __init__(
        self,
        store: ArtifactStore,
        *,
        campaign_id: str,
        task_id: str,
        initial_step: int = 1,
    ) -> None:
        self.store = store
        self.campaign_id = _validate_identifier(campaign_id, "campaign_id")
        self.task_id = _validate_identifier(task_id, "task_id")
        if isinstance(initial_step, bool) or not isinstance(initial_step, int) or initial_step < 0:
            raise ValueError("initial_step must be a non-negative integer")
        self._step_lock = threading.Lock()
        self._next_step = initial_step

    def _allocate_step(self, explicit_step: Optional[int]) -> int:
        if explicit_step is not None:
            if (
                isinstance(explicit_step, bool)
                or not isinstance(explicit_step, int)
                or explicit_step < 0
            ):
                raise ValueError("step_number must be a non-negative integer")
            return explicit_step
        with self._step_lock:
            step = self._next_step
            self._next_step += 1
            return step

    def process_output(
        self,
        *,
        tool_name: str,
        arguments: Any,
        output: str | bytes | bytearray | None,
        exit_code: Optional[int] = None,
        success: bool = True,
        step_number: Optional[int] = None,
    ) -> ArtifactProcessResult:
        """Sanitize, evaluate thresholds, optionally persist, and return bounded text."""
        policy = self.store.policy
        clean_text = sanitize_output_text(output, redact_secrets=policy.redact_secrets)
        byte_size = len(clean_text.encode("utf-8", errors="replace"))
        line_count = _count_lines(clean_text)

        if tool_name in policy.exempt_tools:
            return ArtifactProcessResult(
                text=clean_text,
                offloaded=False,
                artifact=None,
                byte_size=byte_size,
                line_count=line_count,
                was_truncated=False,
            )

        exceeds = (
            len(clean_text) > policy.max_inline_chars
            or line_count > policy.max_inline_lines
        )
        if tool_name in policy.structured_json_tools and line_count <= 1:
            try:
                parsed_json = json.loads(clean_text)
            except ValueError:
                parsed_json = None
            if isinstance(parsed_json, (dict, list)):
                if len(clean_text) <= policy.structured_json_max_inline_chars:
                    exceeds = False
                else:
                    clean_text = json.dumps(parsed_json, indent=2, ensure_ascii=False)
                    byte_size = len(clean_text.encode("utf-8", errors="replace"))
                    line_count = _count_lines(clean_text)
                    exceeds = True

        if not exceeds and not policy.persist_below_threshold:
            return ArtifactProcessResult(
                text=clean_text,
                offloaded=False,
                artifact=None,
                byte_size=byte_size,
                line_count=line_count,
                was_truncated=False,
            )

        resolved_step = self._allocate_step(step_number)
        resolved_exit = extract_exit_code(
            clean_text, success=success, explicit_exit_code=exit_code
        )
        cmd_hash = compute_command_hash(tool_name, arguments)

        record, saved_text = self.store.save_artifact(
            campaign_id=self.campaign_id,
            task_id=self.task_id,
            step_number=resolved_step,
            tool_name=tool_name,
            command_hash=cmd_hash,
            exit_code=resolved_exit,
            raw_output=None,
            sanitized_text=clean_text,
        )

        if not exceeds:
            return ArtifactProcessResult(
                text=saved_text,
                offloaded=False,
                artifact=record,
                byte_size=record.byte_size,
                line_count=record.line_count,
                was_truncated=False,
            )

        preview = self.store.build_preview(artifact=record, text=saved_text)
        return ArtifactProcessResult(
            text=preview,
            offloaded=True,
            artifact=record,
            byte_size=record.byte_size,
            line_count=record.line_count,
            was_truncated=True,
        )

    def intercept_tool_output(
        self,
        *,
        tool_name: str,
        arguments: Any,
        output: str | bytes | bytearray | None,
        success: bool = True,
        exit_code: Optional[int] = None,
    ) -> str:
        """Adapter hook returning the inline or preview string for tool executors."""
        return self.process_output(
            tool_name=tool_name,
            arguments=arguments,
            output=output,
            exit_code=exit_code,
            success=success,
        ).text


def grep_artifact(
    store: ArtifactStore,
    artifact_id: str,
    pattern: str,
    max_matches: int = 40,
    fixed_string: bool = False,
    *,
    expected_campaign_id: Optional[str] = None,
) -> dict[str, Any]:
    """Convenience wrapper delegating to ``ArtifactStore.grep_artifact``."""
    return store.grep_artifact(
        artifact_id,
        pattern,
        max_matches=max_matches,
        fixed_string=fixed_string,
        expected_campaign_id=expected_campaign_id,
    )


def read_artifact_lines(
    store: ArtifactStore,
    artifact_id: str,
    start_line: int,
    end_line: int,
    *,
    expected_campaign_id: Optional[str] = None,
) -> dict[str, Any]:
    """Convenience wrapper delegating to ``ArtifactStore.read_artifact_lines``."""
    return store.read_artifact_lines(
        artifact_id,
        start_line,
        end_line,
        expected_campaign_id=expected_campaign_id,
    )


def create_artifact_tools(
    store: ArtifactStore,
    *,
    campaign_id: Optional[str] = None,
) -> list[Tool]:
    """Build isolated ``grep_artifact`` and ``read_artifact_lines`` ``Tool`` instances.

    These tools are intentionally NOT registered in the global tool registry so
    legacy sessions remain completely unchanged.
    """
    from pentestagent.tools.registry import Tool as ToolCls
    from pentestagent.tools.registry import ToolSchema

    async def _exec_grep(arguments: dict[str, Any], runtime: Any) -> str:
        del runtime
        payload = store.grep_artifact(
            arguments.get("artifact_id", ""),
            arguments.get("pattern", ""),
            max_matches=arguments.get(
                "max_matches", store.policy.grep_max_matches_default
            ),
            fixed_string=bool(arguments.get("fixed_string", False)),
            expected_campaign_id=campaign_id,
        )
        return json.dumps(payload, ensure_ascii=False)

    async def _exec_read(arguments: dict[str, Any], runtime: Any) -> str:
        del runtime
        payload = store.read_artifact_lines(
            arguments.get("artifact_id", ""),
            arguments.get("start_line", 0),
            arguments.get("end_line", 0),
            expected_campaign_id=campaign_id,
        )
        return json.dumps(payload, ensure_ascii=False)

    grep_tool = ToolCls(
        name="grep_artifact",
        description=(
            "Search an offloaded tool output artifact by artifact_id using a "
            "bounded regex or fixed_string pattern."
        ),
        schema=ToolSchema(
            properties={
                "artifact_id": {
                    "type": "string",
                    "description": "Artifact ID returned in the offloaded preview header.",
                },
                "pattern": {
                    "type": "string",
                    "description": "Search pattern (regex by default, or literal when fixed_string=true).",
                },
                "max_matches": {
                    "type": "integer",
                    "description": "Maximum matches to return (default 40, capped at 100).",
                    "default": store.policy.grep_max_matches_default,
                },
                "fixed_string": {
                    "type": "boolean",
                    "description": "Treat pattern as a literal substring instead of a regex.",
                    "default": False,
                },
            },
            required=["artifact_id", "pattern"],
        ),
        execute_fn=_exec_grep,
        category="orchestrator",
    )

    read_tool = ToolCls(
        name="read_artifact_lines",
        description=(
            "Read a numbered slice of lines (max 120 lines per call) from an "
            "offloaded tool output artifact by artifact_id."
        ),
        schema=ToolSchema(
            properties={
                "artifact_id": {
                    "type": "string",
                    "description": "Artifact ID returned in the offloaded preview header.",
                },
                "start_line": {
                    "type": "integer",
                    "description": "1-based inclusive start line number.",
                },
                "end_line": {
                    "type": "integer",
                    "description": "1-based inclusive end line number (clamped to start_line + 119).",
                },
            },
            required=["artifact_id", "start_line", "end_line"],
        ),
        execute_fn=_exec_read,
        category="orchestrator",
    )

    return [grep_tool, read_tool]


__all__ = [
    "ArtifactMiddleware",
    "ArtifactPolicy",
    "ArtifactProcessResult",
    "ArtifactStore",
    "WINDOWS_RESERVED_NAMES",
    "compute_command_hash",
    "create_artifact_tools",
    "extract_exit_code",
    "grep_artifact",
    "read_artifact_lines",
    "sanitize_filename_segment",
    "sanitize_output_text",
]
