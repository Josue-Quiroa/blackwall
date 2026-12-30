"""QA & offensive security regression suite for static audit findings.

Covers:
1. Normal flows
2. Empty / null inputs
3. Malformed data
4. Recursion limits, circular references, infinite loops, timeouts,
   concurrency races, and path traversal protections.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import mcp_servers.ad_guardian_mcp as adg
import pentestagent.interface.cli as cli_module
import pentestagent.mcp.server.mcp_tools as mcp_tools
import pentestagent.tools.notes as notes_module
import pentestagent.tools.token_tracker as token_tracker
from pentestagent.agents.base_agent import AgentMessage, BaseAgent
from pentestagent.agents.crew.worker_pool import WorkerPool
from pentestagent.interface.conversation_store import ConversationStore
from pentestagent.knowledge.rag import RAGEngine
from pentestagent.mcp.tools import format_mcp_result

# ---------------------------------------------------------------------------
# 1. mcp_servers/ad_guardian_mcp.py :: _sanitize_evidence
# ---------------------------------------------------------------------------


class TestSanitizeEvidence:
    @pytest.mark.timeout(5)
    def test_normal_nested_structure(self):
        long_str = "A" * (adg.MAX_EVIDENCE_FIELD_CHARS + 100)
        obj = {"user": "alice", "notes": [long_str, 42, None, True]}
        res = adg._sanitize_evidence(obj)
        assert res["user"] == "alice"
        assert res["notes"][0].endswith("chars)")
        assert res["notes"][1] == 42
        assert res["notes"][2] is None
        assert res["notes"][3] is True

    @pytest.mark.timeout(5)
    def test_empty_and_null_inputs(self):
        assert adg._sanitize_evidence(None) is None
        assert adg._sanitize_evidence("") == ""
        assert adg._sanitize_evidence([]) == []
        assert adg._sanitize_evidence({}) == {}

    @pytest.mark.timeout(5)
    def test_shared_non_cyclic_reference_preserved(self):
        shared = {"k": "v"}
        obj = {"a": shared, "b": shared}
        res = adg._sanitize_evidence(obj)
        assert res == {"a": {"k": "v"}, "b": {"k": "v"}}

    @pytest.mark.timeout(5)
    def test_deep_nesting_bounded_no_recursion_error(self):
        obj: dict = {"leaf": "ok"}
        for _ in range(1500):
            obj = {"child": obj}
        res = adg._sanitize_evidence(obj)
        assert isinstance(res, dict)
        assert "[max depth exceeded]" in json.dumps(res)

    @pytest.mark.timeout(5)
    def test_circular_dict_and_list_handled(self):
        cyc_dict: dict = {"name": "loop"}
        cyc_dict["self"] = cyc_dict
        res_dict = adg._sanitize_evidence(cyc_dict)
        assert res_dict["self"] == "[circular reference]"

        cyc_list: list = ["item"]
        cyc_list.append(cyc_list)
        res_list = adg._sanitize_evidence(cyc_list)
        assert res_list[1] == "[circular reference]"

    @pytest.mark.timeout(5)
    def test_oversized_dict_key_truncated(self):
        huge_key = "K" * (adg.MAX_EVIDENCE_FIELD_CHARS + 500)
        res = adg._sanitize_evidence({huge_key: "val"})
        keys = list(res.keys())
        assert len(keys) == 1
        assert len(keys[0]) < len(huge_key)
        assert "truncated" in keys[0]


# ---------------------------------------------------------------------------
# 2. pentestagent/interface/cli.py :: _parse_nested_json
# ---------------------------------------------------------------------------


class TestCliParseNestedJson:
    def _get_parser(self):
        return cli_module._parse_nested_json

    @pytest.mark.timeout(5)
    def test_normal_nested_json_strings(self):
        parse = self._get_parser()
        inner = json.dumps({"ok": True, "count": 3})
        outer = {"payload": inner, "items": [json.dumps({"x": 1})]}
        res = parse(outer)
        assert res == {"payload": {"ok": True, "count": 3}, "items": [{"x": 1}]}

    @pytest.mark.timeout(5)
    def test_empty_and_null_inputs(self):
        parse = self._get_parser()
        assert parse(None) is None
        assert parse("") == ""
        assert parse([]) == []
        assert parse({}) == {}

    @pytest.mark.timeout(5)
    def test_malformed_json_returns_original(self):
        parse = self._get_parser()
        bad = "{not valid json at all"
        assert parse(bad) == bad

    @pytest.mark.timeout(5)
    def test_deeply_nested_escaped_json_strings_bounded(self):
        parse = self._get_parser()
        # 14 levels of escaped JSON strings (~16 KB); with max_depth=6 it must
        # stop recursing before unwrapping all inner strings.
        payload = json.dumps({"leaf": "end"})
        for _ in range(14):
            payload = json.dumps({"nested": payload})
        res = parse(payload, max_depth=6)
        assert isinstance(res, dict)
        node = res
        depth = 0
        while isinstance(node, dict) and "nested" in node:
            node = node["nested"]
            depth += 1
        assert depth <= 6
        assert isinstance(node, str)

    @pytest.mark.timeout(5)
    def test_deeply_nested_containers_bounded_no_recursion_error(self):
        parse = self._get_parser()
        obj: dict = {"leaf": "ok"}
        for _ in range(1500):
            obj = {"child": obj}
        res = parse(obj)
        assert isinstance(res, dict)

    @pytest.mark.timeout(5)
    def test_circular_structure_handled(self):
        parse = self._get_parser()
        cyc: dict = {"a": 1}
        cyc["self"] = cyc
        res = parse(cyc)
        assert isinstance(res, dict)
        assert res["self"] == "[circular reference]"


# ---------------------------------------------------------------------------
# 3. pentestagent/mcp/tools.py :: format_mcp_result
# ---------------------------------------------------------------------------


class TestFormatMcpResultHardening:
    @pytest.mark.timeout(5)
    def test_normal_content(self):
        assert format_mcp_result([{"type": "text", "text": "hi"}]) == "hi"
        assert "Image (image/png)" in format_mcp_result(
            [{"type": "image", "mimeType": "image/png", "data": "abcdef"}]
        )
        assert format_mcp_result({"content": [{"type": "text", "text": "ok"}]}) == "ok"

    @pytest.mark.timeout(5)
    def test_empty_and_null_fields_do_not_crash(self):
        assert format_mcp_result(None) == "None"
        assert format_mcp_result([]) == ""
        assert format_mcp_result({}) == "{}"
        res = format_mcp_result(
            [
                {"type": "text", "text": None},
                {"type": "image", "mimeType": "image/png", "data": None},
                {"type": "resource", "uri": None},
            ]
        )
        assert isinstance(res, str)
        assert "Image (image/png)" in res

    @pytest.mark.timeout(5)
    def test_deep_nested_content_bounded(self):
        obj: dict = {"content": "leaf"}
        for _ in range(1500):
            obj = {"content": obj}
        res = format_mcp_result(obj)
        assert isinstance(res, str)
        assert "max depth exceeded" in res

    @pytest.mark.timeout(5)
    def test_circular_content_dict_handled(self):
        cyc: dict = {}
        cyc["content"] = cyc
        res = format_mcp_result(cyc)
        assert "circular reference" in res


# ---------------------------------------------------------------------------
# 4. pentestagent/knowledge/rag.py :: RAGEngine._chunk_text
# ---------------------------------------------------------------------------


class TestRagChunkTextSafety:
    def _make_engine(self) -> RAGEngine:
        engine = object.__new__(RAGEngine)
        return engine

    @pytest.mark.timeout(5)
    def test_normal_chunking(self):
        engine = self._make_engine()
        docs = engine._chunk_text("para1\n\npara2\n\npara3", "doc.md", chunk_size=100, overlap=20)
        assert len(docs) >= 1
        assert "para1" in docs[0].content

    @pytest.mark.timeout(5)
    def test_empty_and_whitespace_input(self):
        engine = self._make_engine()
        assert engine._chunk_text("", "empty.txt") == []
        assert engine._chunk_text("   \n\n  ", "blank.txt") == []

    @pytest.mark.timeout(2)
    @pytest.mark.parametrize(
        "chunk_size,overlap",
        [
            (100, 100),  # overlap == chunk_size previously looped forever
            (100, 250),  # overlap > chunk_size previously went backwards forever
            (0, 0),      # chunk_size == 0 previously looped forever
            (-50, 10),   # negative chunk_size previously looped forever
            (50, -10),   # negative overlap
        ],
    )
    def test_malformed_chunk_params_terminate(self, chunk_size, overlap):
        engine = self._make_engine()
        # Single paragraph larger than chunk_size triggers paragraph else-branch
        # or if paragraph branch yields no chunks; use a forced fallback case too.
        text = "A" * 500
        docs = engine._chunk_text(text, "big.txt", chunk_size=chunk_size, overlap=overlap)
        assert isinstance(docs, list)
        assert len(docs) >= 1


# ---------------------------------------------------------------------------
# 5. pentestagent/agents/base_agent.py :: BaseAgent._interact_loop
# ---------------------------------------------------------------------------


class _DummyAgent(BaseAgent):
    def get_system_prompt(self, mode: str = "agent") -> str:
        return "system"

    async def _run_loop(self, task: str):
        if False:
            yield  # pragma: no cover


class _FakeLLM:
    def __init__(self, responses):
        self._responses = list(responses)
        self._idx = 0
        self.budget_breaker = None

    async def generate(self, **kwargs):
        if self._idx < len(self._responses):
            resp = self._responses[self._idx]
            self._idx += 1
            return resp
        return self._responses[-1]


@pytest.mark.asyncio
@pytest.mark.timeout(5)
async def test_interact_loop_normal_stop():
    llm = _FakeLLM(
        [
            SimpleNamespace(
                content="Hello user",
                tool_calls=[],
                reasoning_content=None,
                finish_reason="stop",
            )
        ]
    )
    agent = _DummyAgent(llm=llm, tools=[], runtime=MagicMock(), max_iterations=5)
    msgs = [m async for m in agent._interact_loop()]
    assert len(msgs) == 1
    assert msgs[0].content == "Hello user"


@pytest.mark.asyncio
@pytest.mark.timeout(5)
async def test_interact_loop_terminates_when_finish_reason_is_none():
    llm = _FakeLLM(
        [
            SimpleNamespace(
                content="No finish reason",
                tool_calls=[],
                reasoning_content=None,
                finish_reason=None,
            )
        ]
    )
    agent = _DummyAgent(llm=llm, tools=[], runtime=MagicMock(), max_iterations=5)
    msgs = [m async for m in agent._interact_loop()]
    assert len(msgs) == 1
    assert msgs[0].content == "No finish reason"


@pytest.mark.asyncio
@pytest.mark.timeout(5)
async def test_interact_loop_respects_max_iterations_on_infinite_tool_calls():
    tool_call = SimpleNamespace(
        id="tc1",
        function=SimpleNamespace(name="noop", arguments="{}"),
    )
    llm = _FakeLLM(
        [
            SimpleNamespace(
                content="calling tool",
                tool_calls=[tool_call],
                reasoning_content=None,
                finish_reason="tool_calls",
            )
        ]
    )
    agent = _DummyAgent(llm=llm, tools=[], runtime=MagicMock(), max_iterations=3)
    msgs = [m async for m in agent._interact_loop()]
    assert llm._idx <= 3
    assert any(
        (m.metadata or {}).get("max_iterations_reached") for m in msgs
    )


# ---------------------------------------------------------------------------
# 6. pentestagent/mcp/server/mcp_tools.py :: await_tasks & cancel_task
# ---------------------------------------------------------------------------


class TestMcpToolsAwaitAndCancel:
    @pytest.fixture(autouse=True)
    def clear_tasks(self):
        mcp_tools._tasks.clear()
        mcp_tools._background_tasks.clear() if hasattr(
            mcp_tools, "_background_tasks"
        ) else None
        yield
        mcp_tools._tasks.clear()

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_await_tasks_empty_and_malformed_inputs(self):
        res_empty = await mcp_tools.await_tasks({"task_ids": []})
        assert "No task_ids" in res_empty or res_empty == ""

        res_none = await mcp_tools.await_tasks({"task_ids": None})
        assert "[error]" in res_none

        res_str = await mcp_tools.await_tasks({"task_ids": "abc"})
        assert "[error]" in res_str

    @pytest.mark.asyncio
    @pytest.mark.timeout(2)
    async def test_await_tasks_nonexistent_returns_immediately(self):
        start = time.monotonic()
        res = await mcp_tools.await_tasks(
            {"task_ids": ["does-not-exist"], "timeout_seconds": 60}
        )
        elapsed = time.monotonic() - start
        assert "NOT FOUND" in res
        assert elapsed < 1.0

    @pytest.mark.asyncio
    @pytest.mark.timeout(2)
    async def test_await_tasks_zero_nan_inf_timeouts_safe(self):
        entry = mcp_tools.TaskEntry(
            id="t1",
            task="pending task",
            status="running",
            created_at="2026-01-01T00:00:00",
            agent=MagicMock(),
        )
        mcp_tools._tasks["t1"] = entry

        # timeout_seconds=0 must NOT become 120s
        start = time.monotonic()
        res_zero = await mcp_tools.await_tasks(
            {"task_ids": ["t1"], "timeout_seconds": 0}
        )
        assert "timed out" in res_zero
        assert (time.monotonic() - start) < 1.0

        # NaN / negative / non-numeric must return error cleanly
        for bad_to in (float("nan"), -5, "bad", float("inf")):
            res = await mcp_tools.await_tasks(
                {"task_ids": ["t1"], "timeout_seconds": bad_to}
            )
            assert "[error]" in res

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_await_tasks_normal_done(self):
        entry = mcp_tools.TaskEntry(
            id="t_done",
            task="work",
            status="done",
            created_at="2026-01-01T00:00:00",
            agent=MagicMock(),
            result="finished cleanly",
        )
        mcp_tools._tasks["t_done"] = entry
        res = await mcp_tools.await_tasks({"task_ids": ["t_done"], "timeout_seconds": 5})
        assert "done" in res
        assert "finished cleanly" in res

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_cancel_task_cancels_underlying_asyncio_task(self):
        cancelled = asyncio.Event()

        async def _sleeper():
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        bg = asyncio.create_task(_sleeper())
        # Allow coroutine to enter the try block before cancelling.
        await asyncio.sleep(0)
        entry = mcp_tools.TaskEntry(
            id="t_bg",
            task="sleep",
            status="running",
            created_at="2026-01-01T00:00:00",
            agent=MagicMock(),
            asyncio_task=bg,
        )
        mcp_tools._tasks["t_bg"] = entry
        res = await mcp_tools.cancel_task({"task_id": "t_bg"})
        assert "[ok]" in res
        await asyncio.wait_for(cancelled.wait(), timeout=2.0)
        assert bg.cancelled()


# ---------------------------------------------------------------------------
# 7. pentestagent/agents/crew/worker_pool.py :: circular deps & cancellation
# ---------------------------------------------------------------------------


class TestWorkerPoolSafety:
    def _make_pool(self) -> WorkerPool:
        return WorkerPool(llm=MagicMock(), tools=[], runtime=MagicMock(), target="10.0.0.1")

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_self_dependency_rejected(self):
        pool = self._make_pool()
        with pytest.raises(ValueError, match="self-dependency|circular"):
            await pool.spawn("loop", depends_on=["agent-0"])

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_circular_dependency_rejected(self):
        pool = self._make_pool()
        # Simulate pre-existing cyclic graph edge A -> B
        from pentestagent.agents.crew.models import AgentWorker

        pool._workers["agent-0"] = AgentWorker(
            id="agent-0", task="a", depends_on=["agent-1"]
        )
        pool._next_id = 1
        with pytest.raises(ValueError, match="circular"):
            await pool.spawn("b", depends_on=["agent-0"])

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_wait_for_dependencies_propagates_own_cancellation(self):
        pool = self._make_pool()
        blocker = asyncio.create_task(asyncio.sleep(60))
        pool._tasks["dep-1"] = blocker

        waiter = asyncio.create_task(
            pool._wait_for_dependencies(["dep-1"], worker_id="worker-2")
        )
        await asyncio.sleep(0.05)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter

        blocker.cancel()
        with pytest.raises(asyncio.CancelledError):
            await blocker


# ---------------------------------------------------------------------------
# 8. pentestagent/tools/notes/__init__.py :: races, corrupt JSON, multi-loop
# ---------------------------------------------------------------------------


class TestNotesHardening:
    @pytest.fixture(autouse=True)
    def isolated_notes(self, tmp_path: Path):
        nf = tmp_path / "notes.json"
        notes_module.set_notes_file(nf)
        notes_module._notes.clear()
        yield nf
        notes_module._notes.clear()
        notes_module._custom_notes_file = None

    @pytest.mark.timeout(5)
    @pytest.mark.parametrize("bad_json", ["[]", "null", "123", "{corrupt"])
    def test_malformed_notes_json_does_not_crash(self, isolated_notes: Path, bad_json: str):
        isolated_notes.write_text(bad_json, encoding="utf-8")
        notes_module.set_notes_file(isolated_notes)
        assert notes_module.get_all_notes_sync() == {}

    @pytest.mark.timeout(5)
    def test_multiple_event_loops_no_runtime_error(self):
        async def _op(idx: int):
            await notes_module.notes(
                {"action": "create", "key": f"loop_{idx}", "value": f"v{idx}"},
                runtime=None,
            )
            return await notes_module.get_all_notes()

        r1 = asyncio.run(_op(1))
        r2 = asyncio.run(_op(2))
        assert "loop_1" in r1
        assert "loop_2" in r2

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_concurrent_notes_create_and_sync_reads(self, isolated_notes: Path):
        async def _create(i: int):
            await notes_module.notes(
                {"action": "create", "key": f"k{i}", "value": f"val{i}"},
                runtime=None,
            )
            _ = notes_module.get_all_notes_sync()

        await asyncio.gather(*[_create(i) for i in range(25)])
        data = json.loads(isolated_notes.read_text(encoding="utf-8"))
        assert len(data) == 25


# ---------------------------------------------------------------------------
# 9. pentestagent/tools/token_tracker.py :: races & malformed JSON
# ---------------------------------------------------------------------------


class TestTokenTrackerHardening:
    @pytest.fixture(autouse=True)
    def isolated_tracker(self, tmp_path: Path):
        df = tmp_path / "token_usage.json"
        token_tracker.set_data_file(df)
        yield df
        token_tracker._custom_data_file = None

    @pytest.mark.timeout(5)
    @pytest.mark.parametrize(
        "bad_content",
        [
            "[]",
            "null",
            '{"daily_usage": "not_an_int", "last_reset_date": "2099-01-01"}',
            '{"daily_usage": null}',
            "{broken",
        ],
    )
    def test_malformed_token_usage_json_handled(self, isolated_tracker: Path, bad_content: str):
        isolated_tracker.write_text(bad_content, encoding="utf-8")
        token_tracker.record_usage_sync(10, 5)
        stats = token_tracker.get_stats_sync()
        assert stats["last_total_tokens"] == 15
        assert isinstance(stats["daily_usage"], int)

    @pytest.mark.timeout(5)
    def test_concurrent_record_usage_no_lost_updates_or_corruption(self, isolated_tracker: Path):
        def _worker(_: int):
            for _ in range(10):
                token_tracker.record_usage_sync(1, 2)
                _ = token_tracker.get_stats_sync()

        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(_worker, range(6)))

        stats = token_tracker.get_stats_sync()
        assert stats["daily_usage"] == 6 * 10 * 3
        data = json.loads(isolated_tracker.read_text(encoding="utf-8"))
        assert data["daily_usage"] == 6 * 10 * 3


# ---------------------------------------------------------------------------
# 10. pentestagent/interface/conversation_store.py :: traversal & concurrency
# ---------------------------------------------------------------------------


class TestConversationStoreHardening:
    @pytest.mark.timeout(5)
    @pytest.mark.parametrize(
        "evil_id",
        ["../secret", "../../etc/passwd", "a/b", "a\\b", "..", "", "id\x00null"],
    )
    def test_path_traversal_blocked_in_load_and_save(self, tmp_path: Path, evil_id: str):
        outside = tmp_path / "secret.json"
        outside.write_text(json.dumps({"messages": [{"role": "user", "content": "LEAK"}]}))
        store = ConversationStore(tmp_path / "conversations")

        assert store.load(evil_id) == []
        saved_id = store.save([AgentMessage(role="user", content="hi")], conv_id=evil_id)
        # Either rejected (None) or replaced with a safe generated UUID
        if saved_id is not None:
            assert "/" not in saved_id and "\\" not in saved_id and ".." not in saved_id
            assert saved_id != evil_id
        # Outside file untouched
        assert "LEAK" in outside.read_text(encoding="utf-8")

    @pytest.mark.timeout(5)
    def test_concurrent_saves_keep_valid_index(self, tmp_path: Path):
        store = ConversationStore(tmp_path / "conversations")
        errors: list[Exception] = []

        def _save_many(worker_idx: int):
            try:
                for i in range(5):
                    cid = store.save([AgentMessage(role="user", content=f"w{worker_idx}-{i}")])
                    assert cid is not None
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_save_many, args=(w,)) for w in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        idx_data = json.loads((tmp_path / "conversations" / "index.json").read_text(encoding="utf-8"))
        assert isinstance(idx_data, list)
        assert len(idx_data) == 20


# ---------------------------------------------------------------------------
# 11. Phase 1 gap-closure regressions
# ---------------------------------------------------------------------------


class TestPhase1GapClosures:
    @pytest.mark.timeout(5)
    def test_mcp_tools_outgoing_queue_isolated_per_event_loop_and_utc_aware(self):
        async def _use_queue(msg_id: int):
            q = mcp_tools.get_outgoing_queue()
            await q.put({"id": msg_id})
            item = await q.get()
            return q, item

        q1, item1 = asyncio.run(_use_queue(1))
        q2, item2 = asyncio.run(_use_queue(2))
        assert q1 is not q2
        assert item1 == {"id": 1}
        assert item2 == {"id": 2}

        ts = mcp_tools._utc_now_iso()
        assert "+00:00" in ts or ts.endswith("Z")

    @pytest.mark.asyncio
    @pytest.mark.timeout(5)
    async def test_worker_pool_reset_cancels_tasks_and_clears_state(self):
        from pentestagent.agents.crew.models import AgentWorker

        pool = WorkerPool(llm=MagicMock(), tools=[], runtime=MagicMock(), target="10.0.0.1")
        cancelled = asyncio.Event()

        async def _sleeper():
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                cancelled.set()
                raise

        bg = asyncio.create_task(_sleeper())
        await asyncio.sleep(0)
        pool._workers["agent-0"] = AgentWorker(id="agent-0", task="work")
        pool._tasks["agent-0"] = bg
        pool._results["agent-0"] = "partial"
        pool._next_id = 3

        await pool.reset()

        assert cancelled.is_set()
        assert bg.cancelled()
        assert pool._workers == {}
        assert pool._tasks == {}
        assert pool._results == {}
        assert pool._next_id == 0

    @pytest.mark.timeout(5)
    @pytest.mark.parametrize("target_kind", ["notes", "token_tracker", "conversation_store"])
    def test_atomic_write_closes_fd_and_cleans_tmp_when_fdopen_fails(
        self, tmp_path: Path, monkeypatch, target_kind: str
    ):
        import os

        closed_fds: list[int] = []
        real_close = os.close

        def _spy_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        def _boom_fdopen(*args, **kwargs):
            raise OSError("simulated fdopen failure")

        monkeypatch.setattr(os, "close", _spy_close)
        monkeypatch.setattr(os, "fdopen", _boom_fdopen)

        if target_kind == "notes":
            nf = tmp_path / "notes.json"
            notes_module.set_notes_file(nf)
            notes_module._notes["k"] = {"content": "v", "category": "info"}
            try:
                with pytest.raises(OSError, match="simulated fdopen failure"):
                    notes_module._save_notes_unlocked()
            finally:
                notes_module._notes.clear()
                notes_module._custom_notes_file = None
        elif target_kind == "token_tracker":
            df = tmp_path / "token_usage.json"
            token_tracker.set_data_file(df)
            try:
                with pytest.raises(OSError, match="simulated fdopen failure"):
                    token_tracker._save_unlocked()
            finally:
                token_tracker._custom_data_file = None
        else:
            from pentestagent.interface.conversation_store import _atomic_write_text

            with pytest.raises(OSError, match="simulated fdopen failure"):
                _atomic_write_text(tmp_path / "conv.json", "{}")

        assert len(closed_fds) == 1
        assert list(tmp_path.glob("*.tmp")) == []

    @pytest.mark.timeout(30)
    def test_budget_invalid_env_rate_logs_and_fails_closed(self, monkeypatch, caplog):
        import logging
        from unittest.mock import patch

        from pentestagent.llm.budget import (
            BudgetCircuitBreaker,
            BudgetExceededError,
            BudgetLimits,
        )

        monkeypatch.setenv("COST_PER_MILLION", "not-a-number")
        breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_cost_usd=1.0))

        with (
            caplog.at_level(logging.WARNING, logger="pentestagent.llm.budget"),
            patch("litellm.completion_cost", return_value=0.0),
            patch("litellm.cost_per_token", side_effect=Exception("unknown")),
        ):
            with pytest.raises(BudgetExceededError) as exc_info:
                breaker.check_before_call(model="openai/mystery/unpriced")

        assert exc_info.value.limit_type == "unpriced_model"
        assert any("COST_PER_MILLION" in m for m in caplog.messages)

    @pytest.mark.timeout(5)
    def test_budget_rejects_nan_cost_in_ledger_and_child_usage(self, tmp_path: Path):
        from pentestagent.llm.budget import (
            BudgetCircuitBreaker,
            BudgetExceededError,
            BudgetLimits,
        )

        ledger = tmp_path / "budget.json"
        ledger.write_text(
            json.dumps(
                {
                    "version": 1,
                    "global_limits": {"max_cost_usd": 1.0, "max_steps": 5},
                    "records": [
                        {
                            "record_id": "r1",
                            "model": "gpt-4o",
                            "prompt_tokens": 10,
                            "completion_tokens": 5,
                            "cost_usd": float("nan"),
                            "steps": 1,
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(BudgetExceededError) as exc_info:
            BudgetCircuitBreaker(
                global_limits=BudgetLimits(max_cost_usd=1.0),
                ledger_path=ledger,
            )
        assert exc_info.value.limit_type == "ledger_corrupted"

        breaker = BudgetCircuitBreaker(global_limits=BudgetLimits(max_cost_usd=1.0))
        with pytest.raises(ValueError, match="cost_usd"):
            breaker.merge_child_usage({"task_id": "t1", "cost_usd": float("nan"), "steps": 1})

    @pytest.mark.timeout(5)
    def test_validation_logs_warnings_and_fails_closed(self, monkeypatch, caplog):
        import logging

        import pentestagent.workspaces.validation as validation

        with caplog.at_level(logging.WARNING, logger="pentestagent.workspaces.validation"):
            assert validation.is_target_in_scope("10.0.0.1", ["10.0.0.0/999"]) is False
            assert validation.is_target_in_scope("../bad", ["10.0.0.1"]) is False

            def _explode(*args, **kwargs):
                raise RuntimeError("validator crash")

            monkeypatch.setattr(validation, "is_target_in_scope", _explode)
            with pytest.raises(validation.ScopeError):
                validation.enforce_scope(
                    "terminal",
                    {"command": "curl http://10.0.0.2/"},
                    explicit_scope=["10.0.0.1"],
                )

        assert any("fail-closed" in m for m in caplog.messages)
