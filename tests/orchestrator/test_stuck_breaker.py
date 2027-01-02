"""TDD unit and Hypothesis property tests for orchestrator.stuck_breaker."""

from __future__ import annotations

import math
import random
import re
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from orchestrator.stuck_breaker import (
    StuckAction,
    StuckBreaker,
    StuckBreakerConfig,
    StuckDecision,
    normalize_args,
    normalize_call_signature,
    normalize_error_signature,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def test_config_defaults_and_validation() -> None:
    cfg = StuckBreakerConfig()
    assert cfg.max_steps == 15
    assert cfg.warn_on_repeat_count == 2
    assert cfg.abort_on_repeat_count == 3
    assert cfg.max_consecutive_errors == 4
    assert cfg.pivot_step_ratio == 0.70
    assert cfg.max_pivots == 1

    with pytest.raises(ValueError):
        StuckBreakerConfig(max_steps=0)
    with pytest.raises(ValueError):
        StuckBreakerConfig(max_steps=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StuckBreakerConfig(warn_on_repeat_count=1)
    with pytest.raises(ValueError):
        StuckBreakerConfig(warn_on_repeat_count=3, abort_on_repeat_count=3)
    with pytest.raises(ValueError):
        StuckBreakerConfig(max_consecutive_errors=0)
    with pytest.raises(ValueError):
        StuckBreakerConfig(pivot_step_ratio=0.0)
    with pytest.raises(ValueError):
        StuckBreakerConfig(pivot_step_ratio=1.5)
    with pytest.raises(ValueError):
        StuckBreakerConfig(pivot_step_ratio=math.nan)
    with pytest.raises(ValueError):
        StuckBreakerConfig(pivot_step_ratio=math.inf)
    with pytest.raises(ValueError):
        StuckBreakerConfig(max_pivots=-1)
    with pytest.raises(ValueError):
        StuckBreakerConfig(max_pivots=False)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StuckBreakerConfig(warn_on_repeat_count=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StuckBreakerConfig(abort_on_repeat_count=False)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StuckBreakerConfig(max_consecutive_errors=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        StuckBreakerConfig(pivot_step_ratio=True)  # type: ignore[arg-type]


def test_repeat_signature_1_2_3_escalation() -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=15))

    d1 = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "nmap -sV 10.10.10.10"},
        exit_code=0,
    )
    assert d1.action is StuckAction.CONTINUE
    assert d1.repeat_count == 1
    assert d1.system_message is None
    assert _SHA256_RE.match(d1.call_signature)

    d2 = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "nmap  -sV\t10.10.10.10\n"},
        exit_code=0,
    )
    assert d2.action is StuckAction.WARN
    assert d2.repeat_count == 2
    assert d2.call_signature == d1.call_signature
    assert d2.system_message is not None
    assert len(d2.system_message.strip()) > 0

    d3 = breaker.record_step(
        tool_name="TERMINAL",
        arguments={"command": "  nmap -sV 10.10.10.10  "},
        exit_code=0,
    )
    assert d3.action is StuckAction.ABORT_STUCK
    assert d3.repeat_count == 3
    assert d3.call_signature == d1.call_signature
    assert "repeat" in d3.reason.lower() or "identical" in d3.reason.lower()


def test_normalize_args_key_order_whitespace_and_temp_paths() -> None:
    a = {"b": 2, "a": {"y": "hello   world\n\t!", "x": 1}}
    b = {"a": {"x": 1, "y": "hello world !"}, "b": 2}
    assert normalize_call_signature("tool_x", a) == normalize_call_signature(
        "tool_x", b
    )

    temp_variants = [
        {"command": "nmap -oN /tmp/scan_abc123.txt 10.10.10.10"},
        {"command": "nmap -oN /var/tmp/other_name.log 10.10.10.10"},
        {"command": "nmap -oN /dev/shm/run99 10.10.10.10"},
        {
            "command": (
                r"nmap -oN C:\Users\alice\AppData\Local\Temp\out1.log 10.10.10.10"
            )
        },
        {"command": r"nmap -oN C:\Windows\Temp\scan_2.tmp 10.10.10.10"},
        {"command": r"nmap -oN %TEMP%\myfile.txt 10.10.10.10"},
    ]
    sigs = {normalize_call_signature("terminal", v) for v in temp_variants}
    assert len(sigs) == 1

    # Meaningful differences produce distinct signatures.
    sig_ip1 = normalize_call_signature(
        "terminal", {"command": "nmap -p 80 10.10.10.10"}
    )
    sig_ip2 = normalize_call_signature(
        "terminal", {"command": "nmap -p 80 10.10.10.11"}
    )
    sig_port = normalize_call_signature(
        "terminal", {"command": "nmap -p 443 10.10.10.10"}
    )
    sig_flag = normalize_call_signature(
        "terminal", {"command": "nmap -sU -p 80 10.10.10.10"}
    )
    sig_tool = normalize_call_signature(
        "web_search", {"command": "nmap -p 80 10.10.10.10"}
    )
    assert len({sig_ip1, sig_ip2, sig_port, sig_flag, sig_tool}) == 5


def test_normalize_args_hostile_types() -> None:
    class _Weird:
        def __repr__(self) -> str:
            return "weird-obj"

    normalized = normalize_args(
        {
            "bytes": b"raw\x00bytes",
            "nan": math.nan,
            "inf": math.inf,
            "ninf": -math.inf,
            "set": {"b", "a"},
            "tuple": (1, "  x  y "),
            "custom": _Weird(),
        }
    )
    assert isinstance(normalized, dict)
    sig = normalize_call_signature("terminal", normalized)
    assert _SHA256_RE.match(sig)


def test_normalize_error_signature_ignores_noise_and_respects_exit_code() -> None:
    err1 = (
        "\x1b[31m2026-12-31T10:15:22Z\x1b[0m [pid=1234] "
        "Crash at 0x7fff12ab reading /tmp/run1.log sk-abcdef1234567890"
    )
    err2 = (
        "2026-01-02T23:59:01.123+00:00 [pid: 98765] "
        "Crash at 0xdeadbeef reading /tmp/run2.log sk-zyxwvutsrqponmlk"
    )
    err3 = "12:34:56 pid 42 Crash at 0x00112233 reading C:\\Windows\\Temp\\a.log"
    sig1 = normalize_error_signature(1, err1)
    sig2 = normalize_error_signature(1, err2)
    sig_diff_code = normalize_error_signature(2, err1)
    sig_time_only = normalize_error_signature(1, err3)

    assert _SHA256_RE.match(sig1)
    assert sig1 == sig2
    assert sig1 != sig_diff_code
    assert _SHA256_RE.match(sig_time_only)

    # Empty/None error text still produces deterministic signature.
    assert normalize_error_signature(1, None) == normalize_error_signature(1, "   ")


def test_four_consecutive_errors_warn_then_abort_with_distinct_calls() -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=15, max_consecutive_errors=4))

    for idx in range(2):
        dec = breaker.record_step(
            tool_name="terminal",
            arguments={"command": f"curl http://10.10.10.10/path{idx}"},
            exit_code=1,
            error_text=f"Connection refused #{idx}",
        )
        assert dec.action is StuckAction.CONTINUE
        assert dec.consecutive_errors == idx + 1
        assert dec.error_signature is not None

    dec3 = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "curl http://10.10.10.10/path2"},
        exit_code=1,
        error_text="Connection refused #2",
    )
    assert dec3.action is StuckAction.WARN
    assert dec3.consecutive_errors == 3
    assert dec3.system_message is not None
    assert "3/4" in dec3.system_message
    assert "1 attempt left" in dec3.system_message.lower()

    dec4 = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "curl http://10.10.10.10/path3"},
        exit_code=0,
        tool_exception=True,
        error_text="TimeoutError",
    )
    assert dec4.action is StuckAction.ABORT_STUCK
    assert dec4.consecutive_errors == 4
    assert "consecutive" in dec4.reason.lower()


def test_consecutive_error_warn_edge_cases() -> None:
    # max_consecutive_errors=1 -> immediate abort, no warn
    b1 = StuckBreaker(StuckBreakerConfig(max_steps=10, max_consecutive_errors=1))
    d1 = b1.record_step(tool_name="terminal", arguments={"cmd": "a"}, exit_code=1)
    assert d1.action is StuckAction.ABORT_STUCK

    # max_consecutive_errors=2 -> warn on #1, abort on #2
    b2 = StuckBreaker(StuckBreakerConfig(max_steps=10, max_consecutive_errors=2))
    d2_1 = b2.record_step(tool_name="terminal", arguments={"cmd": "a"}, exit_code=1)
    assert d2_1.action is StuckAction.WARN
    assert d2_1.system_message is not None and "1/2" in d2_1.system_message
    d2_2 = b2.record_step(tool_name="terminal", arguments={"cmd": "b"}, exit_code=1)
    assert d2_2.action is StuckAction.ABORT_STUCK

    # Repeat WARN takes precedence over consecutive-error WARN
    b_rep = StuckBreaker(StuckBreakerConfig(max_steps=10, max_consecutive_errors=3))
    b_rep.record_step(tool_name="terminal", arguments={"cmd": "same"}, exit_code=1)
    d_rep = b_rep.record_step(tool_name="terminal", arguments={"cmd": "same"}, exit_code=1)
    assert d_rep.action is StuckAction.WARN
    assert d_rep.system_message is not None
    assert "repeated an identical" in d_rep.system_message.lower()

    # Error WITH new_facts_count > 0 does not trigger consecutive-error WARN
    b_facts = StuckBreaker(StuckBreakerConfig(max_steps=10, max_consecutive_errors=4))
    b_facts.record_step(tool_name="terminal", arguments={"cmd": "f1"}, exit_code=1)
    b_facts.record_step(tool_name="terminal", arguments={"cmd": "f2"}, exit_code=1)
    b_facts.record_step(tool_name="terminal", arguments={"cmd": "f3"}, exit_code=1)
    d_fact_err = b_facts.record_step(
        tool_name="terminal",
        arguments={"cmd": "f4"},
        exit_code=1,
        new_facts_count=1,
    )
    assert d_fact_err.action is StuckAction.CONTINUE
    assert d_fact_err.consecutive_errors == 3


def test_error_with_new_facts_does_not_increment_consecutive_errors() -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=15, max_consecutive_errors=4))

    d1 = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "cmd 1"},
        exit_code=1,
        new_facts_count=0,
    )
    assert d1.consecutive_errors == 1

    d2 = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "cmd 2"},
        exit_code=1,
        new_facts_count=2,
    )
    assert d2.action is StuckAction.CONTINUE
    assert d2.consecutive_errors == 1
    assert d2.has_evidence_progress is True


def test_consecutive_errors_reset_only_on_success_with_real_progress() -> None:
    # Case 1: success with new facts resets counter.
    b_facts = StuckBreaker(StuckBreakerConfig(max_steps=20, max_consecutive_errors=4))
    for i in range(3):
        b_facts.record_step(
            tool_name="terminal",
            arguments={"command": f"fail {i}"},
            exit_code=1,
        )
    assert b_facts.consecutive_errors == 3

    d_ok = b_facts.record_step(
        tool_name="record_fact",
        arguments={"entity": "host", "ip_or_host": "10.10.10.10"},
        exit_code=0,
        new_facts_count=1,
    )
    assert d_ok.action is StuckAction.CONTINUE
    assert d_ok.consecutive_errors == 0

    d_after = b_facts.record_step(
        tool_name="terminal",
        arguments={"command": "fail after"},
        exit_code=1,
    )
    assert d_after.action is StuckAction.CONTINUE
    assert d_after.consecutive_errors == 1

    # Case 2: success with new useful artifact (unseen sha256) resets counter.
    b_art = StuckBreaker(StuckBreakerConfig(max_steps=20, max_consecutive_errors=4))
    for i in range(3):
        b_art.record_step(
            tool_name="terminal",
            arguments={"command": f"fail {i}"},
            exit_code=1,
        )
    d_art = b_art.record_step(
        tool_name="terminal",
        arguments={"command": "nmap -sV 10.10.10.10"},
        exit_code=0,
        new_artifact_id="art-1",
        artifact_sha256="a" * 64,
        artifact_byte_size=4096,
    )
    assert d_art.consecutive_errors == 0
    assert d_art.has_evidence_progress is True

    # Case 3: success WITHOUT progress does NOT reset counter.
    b_noprog = StuckBreaker(StuckBreakerConfig(max_steps=20, max_consecutive_errors=4))
    for i in range(3):
        b_noprog.record_step(
            tool_name="terminal",
            arguments={"command": f"fail {i}"},
            exit_code=1,
        )
    d_empty = b_noprog.record_step(
        tool_name="terminal",
        arguments={"command": "echo noop"},
        exit_code=0,
        new_facts_count=0,
    )
    assert d_empty.consecutive_errors == 3
    d_abort = b_noprog.record_step(
        tool_name="terminal",
        arguments={"command": "fail 4"},
        exit_code=1,
    )
    assert d_abort.action is StuckAction.ABORT_STUCK

    # Case 4: duplicate artifact sha256 or zero-byte artifact does NOT count as progress.
    b_dup = StuckBreaker(StuckBreakerConfig(max_steps=20, max_consecutive_errors=4))
    b_dup.record_step(
        tool_name="terminal",
        arguments={"command": "scan 1"},
        exit_code=0,
        new_artifact_id="art-1",
        artifact_sha256="b" * 64,
        artifact_byte_size=100,
    )
    for i in range(3):
        b_dup.record_step(
            tool_name="terminal",
            arguments={"command": f"fail {i}"},
            exit_code=1,
        )
    b_dup.record_step(
        tool_name="terminal",
        arguments={"command": "scan 2"},
        exit_code=0,
        new_artifact_id="art-2",
        artifact_sha256="b" * 64,
        artifact_byte_size=100,
    )
    assert b_dup.consecutive_errors == 3
    b_dup.record_step(
        tool_name="terminal",
        arguments={"command": "scan 3"},
        exit_code=0,
        new_artifact_id="art-3",
        artifact_sha256="c" * 64,
        artifact_byte_size=0,
    )
    assert b_dup.consecutive_errors == 3


def test_nudge_pivot_at_70_percent_once_only() -> None:
    # max_steps=10 -> threshold ceil(7.0) = 7
    breaker10 = StuckBreaker(StuckBreakerConfig(max_steps=10))
    actions10: list[StuckAction] = []
    for step in range(1, 11):
        dec = breaker10.record_step(
            tool_name="terminal",
            arguments={"command": f"probe {step}"},
            exit_code=0,
        )
        actions10.append(dec.action)
    assert actions10[:6] == [StuckAction.CONTINUE] * 6
    assert actions10[6] is StuckAction.NUDGE_PIVOT
    assert actions10[7:] == [StuckAction.CONTINUE] * 3
    assert breaker10.pivots_issued == 1

    # max_steps=15 -> threshold ceil(10.5) = 11
    breaker15 = StuckBreaker(StuckBreakerConfig(max_steps=15))
    actions15: list[StuckAction] = []
    for step in range(1, 16):
        dec = breaker15.record_step(
            tool_name="terminal",
            arguments={"command": f"probe {step}"},
            exit_code=0,
        )
        actions15.append(dec.action)
    assert actions15[:10] == [StuckAction.CONTINUE] * 10
    assert actions15[10] is StuckAction.NUDGE_PIVOT
    assert actions15[11:] == [StuckAction.CONTINUE] * 4

    # Progress before 70% suppresses NUDGE_PIVOT completely.
    breaker_prog = StuckBreaker(StuckBreakerConfig(max_steps=10))
    for step in range(1, 11):
        dec = breaker_prog.record_step(
            tool_name="terminal",
            arguments={"command": f"probe {step}"},
            exit_code=0,
            new_facts_count=1 if step == 3 else 0,
        )
        assert dec.action is StuckAction.CONTINUE
    assert breaker_prog.pivots_issued == 0


def test_nudge_pivot_fires_with_dynamic_artifacts_when_zero_facts_recorded() -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=10))
    actions: list[StuckAction] = []
    for step in range(1, 11):
        dec = breaker.record_step(
            tool_name="terminal",
            arguments={"command": f"curl http://10.10.10.10/page/{step}"},
            exit_code=0,
            new_facts_count=0,
            new_artifact_id=f"art-{step}",
            artifact_sha256=f"{step:064x}",
            artifact_byte_size=2048,
        )
        actions.append(dec.action)
    assert breaker.has_evidence_progress is True
    assert actions[:6] == [StuckAction.CONTINUE] * 6
    assert actions[6] is StuckAction.NUDGE_PIVOT
    assert actions[7:] == [StuckAction.CONTINUE] * 3
    assert breaker.pivots_issued == 1


def test_reset_and_snapshot() -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=10))
    breaker.record_step(
        tool_name="terminal",
        arguments={"command": "fail 1"},
        exit_code=1,
        error_text="boom",
    )
    snap = breaker.snapshot()
    assert snap["steps_recorded"] == 1
    assert snap["consecutive_errors"] == 1
    assert snap["pivots_issued"] == 0
    assert snap["has_evidence_progress"] is False
    assert breaker.steps_recorded == 1

    breaker.reset()
    assert breaker.steps_recorded == 0
    assert breaker.consecutive_errors == 0
    assert breaker.pivots_issued == 0
    assert breaker.has_evidence_progress is False


def test_artifact_id_only_and_blank_artifact_id() -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=10))
    d_blank = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "scan a"},
        exit_code=0,
        new_artifact_id="   ",
        artifact_byte_size=10,
    )
    assert d_blank.has_evidence_progress is False

    d_new = breaker.record_step(
        tool_name="terminal",
        arguments={"command": "scan b"},
        exit_code=0,
        new_artifact_id="art-no-sha",
        artifact_byte_size=10,
    )
    assert d_new.has_evidence_progress is True

    breaker.record_step(
        tool_name="terminal",
        arguments={"command": "fail 1"},
        exit_code=1,
    )
    # Reusing the same artifact_id without sha256 does NOT reset errors.
    breaker.record_step(
        tool_name="terminal",
        arguments={"command": "scan c"},
        exit_code=0,
        new_artifact_id="art-no-sha",
        artifact_byte_size=10,
    )
    assert breaker.consecutive_errors == 1


# ---------------------------------------------------------------------------
# Hypothesis Property Tests
# ---------------------------------------------------------------------------

_JSON_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1000, max_value=1000),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=40),
    st.binary(max_size=20),
)
_ARBITRARY_ARGS = st.recursive(
    _JSON_SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(min_size=1, max_size=12), children, max_size=4),
    ),
    max_leaves=8,
)
_STEP_STRATEGY = st.fixed_dictionaries(
    {
        "tool_name": st.text(max_size=20),
        "arguments": _ARBITRARY_ARGS,
        "exit_code": st.integers(min_value=-2, max_value=127),
        "error_text": st.one_of(st.none(), st.text(max_size=80)),
        "tool_exception": st.booleans(),
        "new_facts_count": st.integers(min_value=0, max_value=3),
        "has_artifact": st.booleans(),
    }
)


@settings(max_examples=50, deadline=None)
@given(steps=st.lists(_STEP_STRATEGY, min_size=1, max_size=30))
def test_property_arbitrary_sequences_never_crash_and_pivot_at_most_once(
    steps: list[dict[str, Any]],
) -> None:
    breaker = StuckBreaker(StuckBreakerConfig(max_steps=10))
    pivot_count = 0
    saw_progress = False
    for idx, step in enumerate(steps, start=1):
        art_id = f"art-{idx}" if step["has_artifact"] else None
        art_sha = f"{idx:064x}" if step["has_artifact"] else None
        dec = breaker.record_step(
            tool_name=step["tool_name"],
            arguments=step["arguments"],
            exit_code=step["exit_code"],
            error_text=step["error_text"],
            tool_exception=step["tool_exception"],
            new_facts_count=step["new_facts_count"],
            new_artifact_id=art_id,
            artifact_sha256=art_sha,
            artifact_byte_size=128 if step["has_artifact"] else 0,
        )
        assert isinstance(dec, StuckDecision)
        assert isinstance(dec.action, StuckAction)
        assert _SHA256_RE.match(dec.call_signature)
        if dec.action is StuckAction.NUDGE_PIVOT:
            pivot_count += 1
            assert not saw_progress
        if dec.has_evidence_progress:
            saw_progress = True
    assert pivot_count <= 1


@settings(max_examples=50, deadline=None)
@given(tool_name=st.text(min_size=1, max_size=20), arguments=_ARBITRARY_ARGS)
def test_property_repeated_call_always_terminates_in_abort(
    tool_name: str,
    arguments: Any,
) -> None:
    cfg = StuckBreakerConfig(
        max_steps=15,
        warn_on_repeat_count=2,
        abort_on_repeat_count=3,
    )
    breaker = StuckBreaker(cfg)
    actions = [
        breaker.record_step(
            tool_name=tool_name,
            arguments=arguments,
            exit_code=0,
        ).action
        for _ in range(cfg.abort_on_repeat_count)
    ]
    assert StuckAction.ABORT_STUCK in actions


@settings(max_examples=50, deadline=None)
@given(
    max_err=st.integers(min_value=1, max_value=6),
    tool_names=st.lists(
        st.text(min_size=1, max_size=10), min_size=6, max_size=6, unique=True
    ),
)
def test_property_consecutive_errors_always_terminate_in_abort(
    max_err: int,
    tool_names: list[str],
) -> None:
    breaker = StuckBreaker(
        StuckBreakerConfig(max_steps=20, max_consecutive_errors=max_err)
    )
    aborted_at: int | None = None
    for idx in range(max_err):
        dec = breaker.record_step(
            tool_name=tool_names[idx],
            arguments={"i": idx},
            exit_code=1,
            new_facts_count=0,
        )
        if dec.action is StuckAction.ABORT_STUCK:
            aborted_at = idx + 1
            break
    assert aborted_at == max_err


@settings(max_examples=50, deadline=None)
@given(
    mapping=st.dictionaries(
        st.text(min_size=1, max_size=10),
        st.one_of(
            st.integers(-100, 100),
            st.text(max_size=20),
            st.dictionaries(
                st.text(min_size=1, max_size=8),
                st.integers(-10, 10),
                max_size=4,
            ),
        ),
        min_size=1,
        max_size=8,
    ),
    seed=st.integers(min_value=0, max_value=10_000),
)
def test_property_dict_key_order_invariant(
    mapping: dict[str, Any],
    seed: int,
) -> None:
    rng = random.Random(seed)
    keys = list(mapping.keys())
    rng.shuffle(keys)
    shuffled: dict[str, Any] = {}
    for k in keys:
        val = mapping[k]
        if isinstance(val, dict):
            sub_keys = list(val.keys())
            rng.shuffle(sub_keys)
            shuffled[k] = {sk: val[sk] for sk in sub_keys}
        else:
            shuffled[k] = val
    assert normalize_call_signature("terminal", mapping) == normalize_call_signature(
        "terminal", shuffled
    )
