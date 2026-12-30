"""Chaos & fail-closed resilience tests for Phase 2.

Verifies corrupt/truncated files, invalid UTF-8 bytes, wrong JSON/YAML root
types, and invalid field types across:
- notes.json (pentestagent.tools.notes)
- token_usage.json (pentestagent.tools.token_tracker)
- budget ledger & pricing (pentestagent.llm.budget)
- workspace scope validation (pentestagent.workspaces.validation & manager)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import pentestagent.tools.notes as notes_module
import pentestagent.tools.token_tracker as token_tracker
from pentestagent.llm.budget import (
    BudgetCircuitBreaker,
    BudgetExceededError,
    BudgetLimits,
    PricingTable,
)
from pentestagent.workspaces.manager import WorkspaceManager
from pentestagent.workspaces.validation import (
    ScopeError,
    enforce_scope,
    is_target_in_scope,
    load_targets_file,
    resolve_effective_scope,
)

# ---------------------------------------------------------------------------
# 1. notes.json chaos resilience
# ---------------------------------------------------------------------------


class TestNotesChaosResilience:
    @pytest.fixture(autouse=True)
    def isolated_notes(self, tmp_path: Path):
        nf = tmp_path / "notes.json"
        notes_module.set_notes_file(nf)
        notes_module._notes.clear()
        yield nf
        notes_module._notes.clear()
        notes_module._custom_notes_file = None

    @pytest.mark.asyncio
    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "raw_bytes",
        [
            b"",
            b'{"k": {"content": "unterminated',
            b"\xff\xfe\x00\x80",
            b"[]",
            b"null",
            b"123",
            b'"just a string"',
            b"true",
            json.dumps(
                {
                    "k1": {
                        "content": 12345,
                        "category": None,
                        "confidence": ["bad"],
                        "status": 99,
                    },
                    "k2": {},
                    "k3": None,
                    "k4": [1, 2, 3],
                    "k5": True,
                }
            ).encode("utf-8"),
        ],
    )
    async def test_corrupt_and_invalid_schema_notes_never_crash(
        self, isolated_notes: Path, raw_bytes: bytes
    ):
        isolated_notes.write_bytes(raw_bytes)
        notes_module.set_notes_file(isolated_notes)

        assert isinstance(notes_module.get_all_notes_sync(), dict)
        assert isinstance(await notes_module.get_all_notes(), dict)

        for action_args in (
            {"action": "read", "key": "k1"},
            {"action": "list_all"},
            {"action": "list_truncated"},
        ):
            res = await notes_module.notes(action_args, runtime=None)
            assert isinstance(res, str)

        write_res = await notes_module.notes(
            {"action": "update", "key": "recovery", "value": "ok"}, runtime=None
        )
        assert "recovery" in write_res
        disk = json.loads(isolated_notes.read_text(encoding="utf-8"))
        assert isinstance(disk, dict)
        assert disk["recovery"]["content"] == "ok"


# ---------------------------------------------------------------------------
# 2. token_tracker chaos resilience
# ---------------------------------------------------------------------------


class TestTokenTrackerChaosResilience:
    @pytest.fixture(autouse=True)
    def isolated_tracker(self, tmp_path: Path):
        df = tmp_path / "token_usage.json"
        token_tracker.set_data_file(df)
        yield df
        token_tracker._custom_data_file = None

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "raw_bytes",
        [
            b"",
            b'{"daily_usage": ',
            b"\xff\xfe\xfa",
            b"[]",
            b"null",
            b"42",
            b'"bad"',
            b'{"daily_usage": "not_a_number"}',
            b'{"daily_usage": null}',
            b'{"daily_usage": []}',
            b'{"daily_usage": true}',
            b'{"daily_usage": -500}',
            b'{"daily_usage": Infinity, "last_input_tokens": NaN}',
            b'{"last_reset_date": null}',
            b'{"last_reset_date": 20260101}',
            b'{"last_reset_date": ["2026-01-01"]}',
        ],
    )
    def test_corrupt_and_invalid_token_usage_never_crashes(
        self, isolated_tracker: Path, raw_bytes: bytes
    ):
        isolated_tracker.write_bytes(raw_bytes)
        token_tracker.set_data_file(isolated_tracker)

        stats = token_tracker.get_stats_sync()
        assert isinstance(stats["daily_usage"], int)
        assert stats["daily_usage"] >= 0
        assert isinstance(stats["last_reset_date"], str)
        assert stats["last_reset_date"] != ""

        token_tracker.record_usage_sync(7, 3)
        after = token_tracker.get_stats_sync()
        assert isinstance(after["daily_usage"], int)
        assert after["daily_usage"] >= 10
        assert after["last_total_tokens"] == 10

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "bad_in,bad_out",
        [
            (float("inf"), 1),
            (1, float("nan")),
            ("bad", "worse"),
            (True, False),
            (-10, -20),
        ],
    )
    def test_invalid_record_usage_args_safe(self, bad_in: Any, bad_out: Any):
        token_tracker.record_usage_sync(bad_in, bad_out)
        stats = token_tracker.get_stats_sync()
        assert isinstance(stats["daily_usage"], int)
        assert stats["daily_usage"] >= 0


# ---------------------------------------------------------------------------
# 3. budget.py fail-closed chaos
# ---------------------------------------------------------------------------


_CORRUPT_LEDGERS: list[bytes] = [
    b"",
    b'{"version": 1, "records": [',
    b"\xff\xfe\x00",
    b"[]",
    b"null",
    b"123",
    b'"str"',
    b'{"global_limits": [], "records": []}',
    b'{"global_limits": null, "records": []}',
    b'{"global_limits": {}, "records": null}',
    b'{"global_limits": {}, "records": "bad"}',
    b'{"global_limits": {"max_cost_usd": "ten"}, "records": []}',
    b'{"global_limits": {"max_steps": "five"}, "records": []}',
    b'{"global_limits": {"max_cost_usd": -1.0}, "records": []}',
    b'{"global_limits": {"max_cost_usd": true}, "records": []}',
    b'{"global_limits": {"max_steps": 1.5}, "records": []}',
    b'{"global_limits": {"max_cost_usd": NaN}, "records": []}',
    b'{"global_limits": {"max_cost_usd": 1.0}, "records": [null]}',
    b'{"global_limits": {"max_cost_usd": 1.0}, "records": [123]}',
    b'{"global_limits": {"max_cost_usd": 1.0}, "records": ["corrupt"]}',
    b'{"global_limits": {"max_cost_usd": 1.0}, "records": [[]]}',
]

_BAD_RECORD_LEDGER_VARIANTS: list[dict[str, Any]] = [
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": "abc"},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": None},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": True},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": -0.5},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": float("nan")},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": float("inf")},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": []},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "steps": "five"},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "steps": True},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "steps": float("inf")},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "steps": float("nan")},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "steps": []},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "prompt_tokens": "many"},
    {"record_id": "r1", "model": "gpt-4o", "cost_usd": 0.01, "prompt_tokens": True},
    {
        "record_id": "r1",
        "model": "gpt-4o",
        "cost_usd": 0.01,
        "prompt_tokens": float("inf"),
    },
    {
        "record_id": "r1",
        "model": "gpt-4o",
        "cost_usd": 0.01,
        "completion_tokens": float("nan"),
    },
    {
        "record_id": "r1",
        "model": "gpt-4o",
        "cost_usd": 0.01,
        "completion_tokens": {},
    },
]


class TestBudgetFailClosedChaos:
    @pytest.mark.timeout(15)
    @pytest.mark.parametrize("raw_bytes", _CORRUPT_LEDGERS)
    def test_corrupt_ledger_blocks_on_init(self, tmp_path: Path, raw_bytes: bytes):
        ledger = tmp_path / "ledger.json"
        ledger.write_bytes(raw_bytes)
        with pytest.raises(BudgetExceededError) as exc_info:
            BudgetCircuitBreaker(
                global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=10),
                ledger_path=ledger,
            )
        assert exc_info.value.limit_type == "ledger_corrupted"

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize("bad_record", _BAD_RECORD_LEDGER_VARIANTS)
    def test_invalid_record_fields_block_on_init(
        self, tmp_path: Path, bad_record: dict[str, Any]
    ):
        ledger = tmp_path / "ledger.json"
        ledger.write_text(
            json.dumps(
                {
                    "version": 1,
                    "global_limits": {"max_cost_usd": 5.0, "max_steps": 10},
                    "records": [bad_record],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(BudgetExceededError) as exc_info:
            BudgetCircuitBreaker(
                global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=10),
                ledger_path=ledger,
            )
        assert exc_info.value.limit_type == "ledger_corrupted"

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "corrupt_bytes",
        [
            b'{"version": 1, "records": [',
            b"\xff\xfe\x00",
            b'{"global_limits": {}, "records": [null]}',
            b'{"global_limits": {"max_cost_usd": "ten"}, "records": []}',
        ],
    )
    def test_mid_session_ledger_corruption_fails_closed(
        self, tmp_path: Path, corrupt_bytes: bytes
    ):
        ledger = tmp_path / "ledger.json"
        breaker = BudgetCircuitBreaker(
            global_limits=BudgetLimits(max_cost_usd=5.0, max_steps=10),
            ledger_path=ledger,
        )
        breaker.ensure_ledger_file()
        breaker.record_call("gpt-4o", 10, 5)

        ledger.write_bytes(corrupt_bytes)

        for action in (
            lambda: breaker.check_before_call("gpt-4o"),
            lambda: breaker.record_call("gpt-4o", 10, 5),
            breaker.snapshot,
            breaker.is_exceeded,
            breaker.compute_child_limits,
        ):
            with pytest.raises(BudgetExceededError) as exc_info:
                action()
            assert exc_info.value.limit_type == "ledger_corrupted"

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "raw_bytes",
        [
            b'{"gpt-4o": ',
            b"\xff\xfe\x00",
            b"[]",
            b"null",
            b'{"gpt-4o": {"input": "free", "output": 1.0}}',
            b'{"gpt-4o": {"input": true, "output": 1.0}}',
            b'{"gpt-4o": {"input": -1.0, "output": 1.0}}',
            b'{"gpt-4o": {"input": NaN, "output": 1.0}}',
            b'{"gpt-4o": {"input": Infinity, "output": 1.0}}',
        ],
    )
    def test_pricing_table_rejects_corrupt_or_invalid_files(
        self, tmp_path: Path, raw_bytes: bytes
    ):
        pf = tmp_path / "pricing.json"
        pf.write_bytes(raw_bytes)
        with pytest.raises((ValueError, json.JSONDecodeError, UnicodeDecodeError)):
            PricingTable.from_sources(pricing_file=pf)


# ---------------------------------------------------------------------------
# 4. validation.py & WorkspaceManager fail-closed chaos
# ---------------------------------------------------------------------------


class TestScopeValidationFailClosedChaos:
    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "meta_bytes",
        [
            b":::[unclosed",
            b"\xff\xfe\x00",
            b"[]",
            b"null",
            b"123",
            b'"str"',
            b"targets: 10.0.0.1\n",
            b"targets: null\n",
            b"targets: 123\n",
            b"targets:\n  - 123\n",
            b"targets:\n  - null\n",
            b'targets:\n  - "not valid target!!"\n',
        ],
    )
    def test_corrupt_workspace_meta_blocks_scope_enforcement(
        self, tmp_path: Path, meta_bytes: bytes
    ):
        wm = WorkspaceManager(root=tmp_path)
        wm.create("chaos")
        wm.set_active("chaos")
        wm.meta_path("chaos").write_bytes(meta_bytes)

        with pytest.raises(ScopeError):
            resolve_effective_scope(workspace_manager=wm)
        with pytest.raises(ScopeError):
            enforce_scope("terminal", {"command": "echo hi"}, workspace_manager=wm)

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "active_bytes",
        [
            b"",
            b"   \n\t",
            b"\xff\xfe\x00",
            b"../escape",
            b"nonexistent_ws",
        ],
    )
    def test_corrupt_active_marker_blocks_scope_enforcement(
        self, tmp_path: Path, active_bytes: bytes
    ):
        wm = WorkspaceManager(root=tmp_path)
        wm.active_marker().write_bytes(active_bytes)

        with pytest.raises(ScopeError):
            resolve_effective_scope(workspace_manager=wm)
        with pytest.raises(ScopeError):
            enforce_scope("terminal", {"command": "echo hi"}, workspace_manager=wm)

    @pytest.mark.timeout(15)
    def test_load_targets_file_fails_closed(self, tmp_path: Path):
        with pytest.raises(ScopeError):
            load_targets_file(tmp_path / "missing.txt")
        with pytest.raises(ScopeError):
            load_targets_file(tmp_path)

        bad_utf8 = tmp_path / "bad_utf8.txt"
        bad_utf8.write_bytes(b"\xff\xfe\x00")
        with pytest.raises(ScopeError):
            load_targets_file(bad_utf8)

        empty = tmp_path / "empty.txt"
        empty.write_text("", encoding="utf-8")
        with pytest.raises(ScopeError):
            load_targets_file(empty)

        comments = tmp_path / "comments.txt"
        comments.write_text("# only a comment\n   # another\n", encoding="utf-8")
        with pytest.raises(ScopeError):
            load_targets_file(comments)

        invalid = tmp_path / "invalid.txt"
        invalid.write_text("10.0.0.1\nnot a target!!\n", encoding="utf-8")
        with pytest.raises(ScopeError):
            load_targets_file(invalid)

        oversized = tmp_path / "oversized.txt"
        oversized.write_text("10.0.0.1\n" * 10, encoding="utf-8")
        with pytest.raises(ScopeError):
            load_targets_file(oversized, max_bytes=16)

    @pytest.mark.timeout(15)
    @pytest.mark.parametrize(
        "bad_scope",
        [{}, 123, "10.0.0.1", [None], [123], ["bad!!"], []],
    )
    def test_invalid_explicit_scope_blocks(self, tmp_path: Path, bad_scope: Any):
        wm = WorkspaceManager(root=tmp_path)
        with pytest.raises(ScopeError):
            resolve_effective_scope(explicit_scope=bad_scope, workspace_manager=wm)
        with pytest.raises(ScopeError):
            enforce_scope(
                "terminal",
                {"command": "curl http://10.0.0.1/"},
                explicit_scope=bad_scope,
                workspace_manager=wm,
            )

    @pytest.mark.timeout(15)
    def test_is_target_in_scope_fails_closed_without_raising(self):
        for candidate in (None, 123, [], {}, float("nan"), "10.0.0.0/999", "../bad"):
            assert is_target_in_scope(candidate, ["10.0.0.1"]) is False
        for allowed in (None, [], "10.0.0.1", [None, 123, "bad/999"]):
            assert is_target_in_scope("10.0.0.1", allowed) is False
