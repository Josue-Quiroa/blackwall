"""Deterministic loop and no-progress detector for Blackwall Phase 3 workers."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Optional

from .artifacts import sanitize_output_text

_WHITESPACE_RE = re.compile(r"\s+")
_WIN_USER_TEMP_RE = re.compile(
    r"[A-Za-z]:\\Users\\[^\\/\s\"'`]+\\AppData\\Local\\Temp\\[^\s\"'`]+",
    re.IGNORECASE,
)
_WIN_SYS_TEMP_RE = re.compile(r"[A-Za-z]:\\Windows\\Temp\\[^\s\"'`]+", re.IGNORECASE)
_ENV_TEMP_RE = re.compile(r"%(?:TEMP|TMP)%\\[^\s\"'`]+", re.IGNORECASE)
_POSIX_TEMP_RE = re.compile(r"(?<![A-Za-z0-9._-])/(?:tmp|var/tmp|dev/shm)/[^\s\"'`]+")

_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_TIME_ONLY_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
_PID_RE = re.compile(r"\bpid\s*(?:[:=]\s*|\s+)\d+\b", re.IGNORECASE)
_HEX_ADDR_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_MAX_ERROR_SIG_CHARS = 512


class StuckAction(str, Enum):
    """Control action emitted by ``StuckBreaker`` after each tool step."""

    CONTINUE = "continue"
    WARN = "warn"
    NUDGE_PIVOT = "nudge_pivot"
    ABORT_STUCK = "abort_stuck"


def _require_int(value: Any, name: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
    return value


@dataclass(frozen=True)
class StuckBreakerConfig:
    """Strict, validated thresholds controlling loop and stagnation detection."""

    max_steps: int = 15
    warn_on_repeat_count: int = 2
    abort_on_repeat_count: int = 3
    max_consecutive_errors: int = 4
    pivot_step_ratio: float = 0.70
    max_pivots: int = 1

    def __post_init__(self) -> None:
        _require_int(self.max_steps, "max_steps", minimum=1)
        _require_int(self.warn_on_repeat_count, "warn_on_repeat_count", minimum=2)
        _require_int(
            self.abort_on_repeat_count,
            "abort_on_repeat_count",
            minimum=self.warn_on_repeat_count + 1,
        )
        _require_int(
            self.max_consecutive_errors, "max_consecutive_errors", minimum=1
        )
        if (
            isinstance(self.pivot_step_ratio, bool)
            or not isinstance(self.pivot_step_ratio, (int, float))
            or not math.isfinite(float(self.pivot_step_ratio))
            or not (0.0 < float(self.pivot_step_ratio) <= 1.0)
        ):
            raise ValueError(
                f"pivot_step_ratio must be finite in (0, 1.0], got {self.pivot_step_ratio!r}"
            )
        _require_int(self.max_pivots, "max_pivots", minimum=0)


@dataclass(frozen=True)
class StuckDecision:
    """Structured decision returned by ``StuckBreaker.record_step``."""

    action: StuckAction
    reason: str
    system_message: Optional[str]
    call_signature: str
    error_signature: Optional[str]
    repeat_count: int
    consecutive_errors: int
    step_number: int
    has_evidence_progress: bool


def _normalize_temp_paths(text: str) -> str:
    """Replace ephemeral POSIX and Windows temporary file paths with ``<TMP_PATH>``."""
    out = _WIN_USER_TEMP_RE.sub("<TMP_PATH>", text)
    out = _WIN_SYS_TEMP_RE.sub("<TMP_PATH>", out)
    out = _ENV_TEMP_RE.sub("<TMP_PATH>", out)
    out = _POSIX_TEMP_RE.sub("<TMP_PATH>", out)
    return out


def _normalize_string(value: str) -> str:
    cleaned = sanitize_output_text(value, redact_secrets=False)
    cleaned = _normalize_temp_paths(cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def normalize_args(arguments: Any) -> Any:
    """Deterministically normalize arbitrary tool arguments for signature hashing.

    - Recursively sorts mapping keys (JSON key-order invariant).
    - Collapses redundant whitespace and replaces ephemeral temp paths with ``<TMP_PATH>``.
    - Safely converts bytes, non-finite floats, sets, tuples, and arbitrary objects.
    """
    if arguments is None or isinstance(arguments, (bool, int)):
        return arguments
    if isinstance(arguments, float):
        if math.isnan(arguments):
            return "<NaN>"
        if math.isinf(arguments):
            return "<+Inf>" if arguments > 0 else "<-Inf>"
        return arguments
    if isinstance(arguments, str):
        return _normalize_string(arguments)
    if isinstance(arguments, (bytes, bytearray)):
        return _normalize_string(bytes(arguments).decode("utf-8", errors="replace"))
    if isinstance(arguments, Mapping):
        items: list[tuple[str, Any]] = [
            (_normalize_string(str(k)), normalize_args(v))
            for k, v in arguments.items()
        ]
        items.sort(key=lambda pair: (pair[0], _canonical_json(pair[1])))
        return dict(items)
    if isinstance(arguments, (list, tuple)):
        return [normalize_args(item) for item in arguments]
    if isinstance(arguments, (set, frozenset)):
        normalized_items = [normalize_args(item) for item in arguments]
        normalized_items.sort(key=_canonical_json)
        return normalized_items
    return _normalize_string(repr(arguments))


def normalize_call_signature(tool_name: str, arguments: Any) -> str:
    """Compute a 64-char lowercase SHA-256 hex signature for ``(tool_name, args)``."""
    norm_tool = _normalize_string(str(tool_name)).lower()
    norm_args = normalize_args(arguments)
    payload = f"{norm_tool}\n{_canonical_json(norm_args)}".encode(
        "utf-8", errors="replace"
    )
    return hashlib.sha256(payload).hexdigest()


def normalize_error_signature(exit_code: int, error_text: Optional[str]) -> str:
    """Compute a 64-char lowercase SHA-256 hex signature for an error outcome."""
    cleaned = sanitize_output_text(error_text, redact_secrets=True)
    cleaned = _ISO_TS_RE.sub("<TS>", cleaned)
    cleaned = _TIME_ONLY_RE.sub("<TIME>", cleaned)
    cleaned = _PID_RE.sub("<PID>", cleaned)
    cleaned = _HEX_ADDR_RE.sub("<HEX>", cleaned)
    cleaned = _normalize_temp_paths(cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    bounded = cleaned[:_MAX_ERROR_SIG_CHARS]
    payload = f"exit={int(exit_code)}\n{bounded}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


class StuckBreaker:
    """Tracks repeated tool invocations, consecutive errors, and evidence stagnation."""

    def __init__(self, config: Optional[StuckBreakerConfig] = None) -> None:
        self.config = config if config is not None else StuckBreakerConfig()
        self._pivot_step = max(
            1, math.ceil(round(self.config.max_steps * self.config.pivot_step_ratio, 9))
        )
        self._call_counts: dict[str, int] = {}
        self._seen_artifact_shas: set[str] = set()
        self._seen_artifact_ids: set[str] = set()
        self._consecutive_errors = 0
        self._steps_recorded = 0
        self._pivots_issued = 0
        self._has_evidence_progress = False
        self._has_fact_progress = False

    @property
    def consecutive_errors(self) -> int:
        """Current count of consecutive tool errors without new facts."""
        return self._consecutive_errors

    @property
    def steps_recorded(self) -> int:
        """Total tool steps observed since initialization or last reset."""
        return self._steps_recorded

    @property
    def pivots_issued(self) -> int:
        """Number of ``NUDGE_PIVOT`` directives already emitted."""
        return self._pivots_issued

    @property
    def has_evidence_progress(self) -> bool:
        """Whether at least one new fact or new useful artifact has been recorded."""
        return self._has_evidence_progress

    def reset(self) -> None:
        """Clear all accumulated per-task tracking state."""
        self._call_counts.clear()
        self._seen_artifact_shas.clear()
        self._seen_artifact_ids.clear()
        self._consecutive_errors = 0
        self._steps_recorded = 0
        self._pivots_issued = 0
        self._has_evidence_progress = False
        self._has_fact_progress = False

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable summary of current detector counters."""
        return {
            "steps_recorded": self._steps_recorded,
            "consecutive_errors": self._consecutive_errors,
            "pivots_issued": self._pivots_issued,
            "has_evidence_progress": self._has_evidence_progress,
            "unique_signatures": len(self._call_counts),
            "pivot_step": self._pivot_step,
        }

    def _check_useful_artifact(
        self,
        *,
        is_error: bool,
        new_artifact_id: Optional[str],
        artifact_sha256: Optional[str],
        artifact_byte_size: Optional[int],
    ) -> bool:
        if is_error or not isinstance(new_artifact_id, str):
            return False
        art_id = new_artifact_id.strip()
        if not art_id:
            return False
        if artifact_byte_size is not None and artifact_byte_size <= 0:
            return False

        if isinstance(artifact_sha256, str) and artifact_sha256.strip():
            sha = artifact_sha256.strip().lower()
            if sha in self._seen_artifact_shas:
                return False
            self._seen_artifact_shas.add(sha)
            self._seen_artifact_ids.add(art_id)
            return True

        if art_id in self._seen_artifact_ids:
            return False
        self._seen_artifact_ids.add(art_id)
        return True

    def record_step(
        self,
        *,
        tool_name: str,
        arguments: Any,
        exit_code: int,
        error_text: Optional[str] = None,
        tool_exception: bool = False,
        new_facts_count: int = 0,
        new_artifact_id: Optional[str] = None,
        artifact_sha256: Optional[str] = None,
        artifact_byte_size: Optional[int] = None,
        step_number: Optional[int] = None,
    ) -> StuckDecision:
        """Evaluate one executed tool step and return the required control action."""
        self._steps_recorded += 1
        effective_step = (
            step_number
            if (
                step_number is not None
                and not isinstance(step_number, bool)
                and isinstance(step_number, int)
                and step_number >= 1
            )
            else self._steps_recorded
        )

        call_sig = normalize_call_signature(tool_name, arguments)
        repeat_count = self._call_counts.get(call_sig, 0) + 1
        self._call_counts[call_sig] = repeat_count

        is_error = (exit_code != 0) or bool(tool_exception)
        error_sig = (
            normalize_error_signature(exit_code, error_text) if is_error else None
        )

        safe_new_facts = (
            max(0, new_facts_count)
            if not isinstance(new_facts_count, bool)
            and isinstance(new_facts_count, int)
            else 0
        )
        useful_artifact = self._check_useful_artifact(
            is_error=is_error,
            new_artifact_id=new_artifact_id,
            artifact_sha256=artifact_sha256,
            artifact_byte_size=artifact_byte_size,
        )
        step_progress = (safe_new_facts > 0) or useful_artifact
        if step_progress:
            self._has_evidence_progress = True
        if safe_new_facts > 0:
            self._has_fact_progress = True

        if is_error:
            if safe_new_facts == 0:
                self._consecutive_errors += 1
        elif step_progress:
            self._consecutive_errors = 0

        cfg = self.config
        if repeat_count >= cfg.abort_on_repeat_count:
            reason = (
                f"Repeated identical tool call detected {repeat_count} times "
                f"(tool={_normalize_string(str(tool_name))}, sig={call_sig[:12]})"
            )
            return StuckDecision(
                action=StuckAction.ABORT_STUCK,
                reason=reason,
                system_message=None,
                call_signature=call_sig,
                error_signature=error_sig,
                repeat_count=repeat_count,
                consecutive_errors=self._consecutive_errors,
                step_number=effective_step,
                has_evidence_progress=self._has_evidence_progress,
            )

        if self._consecutive_errors >= cfg.max_consecutive_errors:
            reason = (
                f"Reached {self._consecutive_errors} consecutive tool errors "
                f"without new facts (limit={cfg.max_consecutive_errors})"
            )
            return StuckDecision(
                action=StuckAction.ABORT_STUCK,
                reason=reason,
                system_message=None,
                call_signature=call_sig,
                error_signature=error_sig,
                repeat_count=repeat_count,
                consecutive_errors=self._consecutive_errors,
                step_number=effective_step,
                has_evidence_progress=self._has_evidence_progress,
            )

        if repeat_count >= cfg.warn_on_repeat_count:
            reason = (
                f"Duplicate tool call #{repeat_count} detected "
                f"(tool={_normalize_string(str(tool_name))}, sig={call_sig[:12]})"
            )
            directive = (
                f"[STUCK_WARNING] You repeated an identical '{_normalize_string(str(tool_name))}' "
                f"call ({repeat_count}/{cfg.abort_on_repeat_count}). "
                "Change your tactic, tool, or parameters immediately. "
                "Repeating it again will abort this task as stuck."
            )
            return StuckDecision(
                action=StuckAction.WARN,
                reason=reason,
                system_message=directive,
                call_signature=call_sig,
                error_signature=error_sig,
                repeat_count=repeat_count,
                consecutive_errors=self._consecutive_errors,
                step_number=effective_step,
                has_evidence_progress=self._has_evidence_progress,
            )

        if (
            is_error
            and safe_new_facts == 0
            and cfg.max_consecutive_errors >= 2
            and self._consecutive_errors == cfg.max_consecutive_errors - 1
        ):
            reason = (
                f"Reached {self._consecutive_errors}/{cfg.max_consecutive_errors} "
                "consecutive tool errors without new facts"
            )
            directive = (
                f"[STUCK_WARNING] You have {self._consecutive_errors}/"
                f"{cfg.max_consecutive_errors} consecutive tool errors without new "
                "facts (1 attempt left before aborting as STUCK). Avoid shell "
                "operators, privileged commands, background daemons, or broken "
                "flags; change your approach immediately or finish cleanly with "
                "your final JSON."
            )
            return StuckDecision(
                action=StuckAction.WARN,
                reason=reason,
                system_message=directive,
                call_signature=call_sig,
                error_signature=error_sig,
                repeat_count=repeat_count,
                consecutive_errors=self._consecutive_errors,
                step_number=effective_step,
                has_evidence_progress=self._has_evidence_progress,
            )

        if (
            not self._has_fact_progress
            and self._pivots_issued < cfg.max_pivots
            and effective_step >= self._pivot_step
        ):
            self._pivots_issued += 1
            reason = (
                f"No new facts recorded in FactStore after {effective_step}/{cfg.max_steps} "
                f"steps (>= {int(round(cfg.pivot_step_ratio * 100))}%)"
            )
            directive = (
                f"[NUDGE_PIVOT] You have used {effective_step}/{cfg.max_steps} steps "
                "without recording new facts in FactStore. "
                "Pivot to a different technique/service or record verified facts "
                "and finish cleanly."
            )
            return StuckDecision(
                action=StuckAction.NUDGE_PIVOT,
                reason=reason,
                system_message=directive,
                call_signature=call_sig,
                error_signature=error_sig,
                repeat_count=repeat_count,
                consecutive_errors=self._consecutive_errors,
                step_number=effective_step,
                has_evidence_progress=self._has_evidence_progress,
            )

        return StuckDecision(
            action=StuckAction.CONTINUE,
            reason="ok",
            system_message=None,
            call_signature=call_sig,
            error_signature=error_sig,
            repeat_count=repeat_count,
            consecutive_errors=self._consecutive_errors,
            step_number=effective_step,
            has_evidence_progress=self._has_evidence_progress,
        )


__all__ = [
    "StuckAction",
    "StuckBreaker",
    "StuckBreakerConfig",
    "StuckDecision",
    "normalize_args",
    "normalize_call_signature",
    "normalize_error_signature",
]
