"""Real Windows concurrency & parallel stress tests for Phase 2.

Covers:
- 20 concurrent OS threads reading/writing tmp_path across:
  - pentestagent.tools.notes (20 distinct event loops)
  - pentestagent.tools.token_tracker
  - pentestagent.interface.conversation_store (shared + 20 distinct instances)
  - pentestagent.store.sqlite_store (FactStore, WAL mode)
- Parallel WorkerPool stress combining spawn, cancel, cancel_all, reset,
  wait_for, and re-entrant status/worker/result reads.
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import pentestagent.tools.notes as notes_module
import pentestagent.tools.token_tracker as token_tracker
from pentestagent.agents.base_agent import AgentMessage
from pentestagent.agents.crew.worker_pool import WorkerPool
from pentestagent.interface.conversation_store import ConversationStore
from pentestagent.store.sqlite_store import FactStore


@pytest.mark.timeout(30)
def test_notes_20_threads_concurrent_read_write(tmp_path: Path):
    nf = tmp_path / "notes.json"
    notes_module.set_notes_file(nf)
    notes_module._notes.clear()
    threads_count = 20
    iterations = 5
    barrier = threading.Barrier(threads_count)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def _worker(tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)

            async def _run_ops() -> None:
                key = f"t{tid}"
                for i in range(iterations):
                    action = "create" if i == 0 else "update"
                    await notes_module.notes(
                        {"action": action, "key": key, "value": f"v-{tid}-{i}"},
                        runtime=None,
                    )
                    _ = await notes_module.notes(
                        {"action": "read", "key": key}, runtime=None
                    )
                    _ = await notes_module.notes(
                        {"action": "list_all"}, runtime=None
                    )
                    _ = notes_module.get_all_notes_sync()

            asyncio.run(_run_ops())
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    try:
        threads = [
            threading.Thread(target=_worker, args=(tid,))
            for tid in range(threads_count)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=25.0)
            assert not t.is_alive(), "notes stress thread hung"

        assert errors == [], f"Errors during 20-thread notes stress: {errors!r}"
        data = json.loads(nf.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        assert len(data) == threads_count
        for tid in range(threads_count):
            entry = data[f"t{tid}"]
            assert isinstance(entry, dict)
            assert entry["content"] == f"v-{tid}-{iterations - 1}"
        assert list(tmp_path.glob("*.tmp")) == []
    finally:
        notes_module._notes.clear()
        notes_module._custom_notes_file = None


@pytest.mark.timeout(30)
def test_token_tracker_20_threads_concurrent_read_write(tmp_path: Path):
    df = tmp_path / "token_usage.json"
    token_tracker.set_data_file(df)
    threads_count = 20
    iterations = 10
    barrier = threading.Barrier(threads_count)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def _worker(_tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            for _ in range(iterations):
                token_tracker.record_usage_sync(2, 3)
                snap = token_tracker.get_stats_sync()
                assert isinstance(snap["daily_usage"], int)
                assert snap["daily_usage"] >= 0
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    try:
        threads = [
            threading.Thread(target=_worker, args=(tid,))
            for tid in range(threads_count)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=25.0)
            assert not t.is_alive(), "token_tracker stress thread hung"

        assert errors == [], f"Errors during 20-thread token_tracker stress: {errors!r}"
        expected = threads_count * iterations * 5
        assert token_tracker.get_stats_sync()["daily_usage"] == expected
        disk = json.loads(df.read_text(encoding="utf-8"))
        assert disk["daily_usage"] == expected
        assert list(tmp_path.glob("*.tmp")) == []
    finally:
        token_tracker._custom_data_file = None


@pytest.mark.timeout(30)
def test_conversation_store_20_threads_shared_instance(tmp_path: Path):
    conv_dir = tmp_path / "conversations_shared"
    store = ConversationStore(conv_dir)
    shared_id = store.save([AgentMessage(role="user", content="seed")])
    assert shared_id is not None

    threads_count = 20
    iterations = 5
    barrier = threading.Barrier(threads_count)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def _worker(tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            for i in range(iterations):
                updated = store.save(
                    [AgentMessage(role="user", content=f"shared-{tid}-{i}")],
                    conv_id=shared_id,
                )
                assert updated == shared_id
                _ = store.load(shared_id)
                _ = store.list_conversations()
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    threads = [
        threading.Thread(target=_worker, args=(tid,)) for tid in range(threads_count)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=25.0)
        assert not t.is_alive(), "conversation_store shared stress thread hung"

    assert errors == [], f"Errors during shared ConversationStore stress: {errors!r}"
    idx = json.loads((conv_dir / "index.json").read_text(encoding="utf-8"))
    assert isinstance(idx, list)
    assert len(idx) <= ConversationStore.MAX_CONVERSATIONS
    for jf in conv_dir.glob("*.json"):
        parsed = json.loads(jf.read_text(encoding="utf-8"))
        assert isinstance(parsed, (dict, list))
    assert list(conv_dir.glob("*.tmp")) == []


@pytest.mark.timeout(30)
def test_conversation_store_20_threads_multi_instance(tmp_path: Path):
    conv_dir = tmp_path / "conversations_multi"
    threads_count = 20
    iterations = 4
    barrier = threading.Barrier(threads_count)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def _worker(tid: int) -> None:
        try:
            local_store = ConversationStore(conv_dir)
            barrier.wait(timeout=10.0)
            for i in range(iterations):
                cid = local_store.save(
                    [AgentMessage(role="user", content=f"multi-{tid}-{i}")]
                )
                assert cid is not None
                _ = local_store.load(cid)
                _ = local_store.list_conversations()
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    threads = [
        threading.Thread(target=_worker, args=(tid,)) for tid in range(threads_count)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=25.0)
        assert not t.is_alive(), "conversation_store multi-instance thread hung"

    assert (
        errors == []
    ), f"Errors during multi-instance ConversationStore stress: {errors!r}"
    idx = json.loads((conv_dir / "index.json").read_text(encoding="utf-8"))
    assert isinstance(idx, list)
    assert len(idx) <= ConversationStore.MAX_CONVERSATIONS
    for jf in conv_dir.glob("*.json"):
        parsed = json.loads(jf.read_text(encoding="utf-8"))
        assert isinstance(parsed, (dict, list))
    assert list(conv_dir.glob("*.tmp")) == []


@pytest.mark.timeout(30)
def test_sqlite_store_20_threads_wal_concurrent_read_write(tmp_path: Path):
    db_path = tmp_path / "facts.db"
    bootstrap = FactStore(db_path)
    assert bootstrap.get_pragmas()["journal_mode"].lower() == "wal"

    threads_count = 20
    iterations = 5
    barrier = threading.Barrier(threads_count)
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def _worker(tid: int) -> None:
        try:
            barrier.wait(timeout=10.0)
            store = FactStore(db_path)
            host = f"10.0.0.{tid + 1}"
            for i in range(iterations):
                store.upsert_host(host, os="Linux", scope_tag=f"t{tid}")
                store.upsert_service(
                    host, 1000 + i, proto="tcp", service="http", version=f"1.{i}"
                )
                store.upsert_credential(
                    f"user_{tid}_{i}", "password", "ref:vault/item", source="test"
                )
                store.upsert_finding(
                    title=f"Finding {tid}-{i}",
                    severity="medium",
                    target=host,
                    verified=True,
                    evidence_cmd="echo ok",
                    external_ref=f"stress:{tid}:{i}",
                )
                _ = store.query_hosts(host=host)
                _ = store.query_services(host=host)
                _ = store.query_findings(target=host)
                _ = store.get_summary()
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    threads = [
        threading.Thread(target=_worker, args=(tid,)) for tid in range(threads_count)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=25.0)
        assert not t.is_alive(), "sqlite_store stress thread hung"

    assert errors == [], f"Errors during 20-thread sqlite_store WAL stress: {errors!r}"
    summary = bootstrap.get_summary()
    assert summary["hosts"] == threads_count
    assert summary["services"] == threads_count * iterations
    assert summary["findings_total"] == threads_count * iterations
    assert bootstrap.get_pragmas()["journal_mode"].lower() == "wal"


@pytest.mark.asyncio
@pytest.mark.timeout(30)
async def test_worker_pool_parallel_spawn_cancel_reset_stress(monkeypatch):
    class _FakeAgent:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self._task_plan = None

        async def agent_loop(self, task: str):
            for step in range(3):
                await asyncio.sleep(0.001)
                yield SimpleNamespace(
                    content=f"step {step} for {task}",
                    tool_calls=[],
                    tool_results=[],
                    usage={"total_tokens": 5},
                    metadata={"intermediate": step < 2},
                )

    import pentestagent.agents.pa_agent as pa_agent_mod

    monkeypatch.setattr(pa_agent_mod, "PentestAgentAgent", _FakeAgent)

    callback_errors: list[BaseException] = []
    pool_ref: list[WorkerPool] = []

    def _on_event(worker_id: str, event: str, data: dict) -> None:
        if not pool_ref:
            return
        p = pool_ref[0]
        try:
            _ = p.get_all_status()
            _ = p.get_workers()
            _ = p.get_results()
        except BaseException as exc:
            callback_errors.append(exc)

    pool = WorkerPool(
        llm=MagicMock(),
        tools=[],
        runtime=MagicMock(plan=None),
        target="10.0.0.1",
        on_worker_event=_on_event,
    )
    pool_ref.append(pool)

    spawned_ids: list[str] = []

    async def _spawner(idx: int) -> None:
        for i in range(6):
            deps = [spawned_ids[-1]] if (i % 2 == 1 and spawned_ids) else None
            try:
                wid = await pool.spawn(f"task-{idx}-{i}", depends_on=deps)
                spawned_ids.append(wid)
            except ValueError:
                pass
            await asyncio.sleep(0)

    async def _canceller() -> None:
        for _ in range(10):
            if spawned_ids:
                await pool.cancel(spawned_ids[-1])
            await asyncio.sleep(0.001)

    async def _cancel_all_loop() -> None:
        for _ in range(4):
            await asyncio.sleep(0.003)
            await pool.cancel_all()

    async def _resetter() -> None:
        for _ in range(3):
            await asyncio.sleep(0.005)
            await pool.reset()

    async def _reader() -> None:
        for _ in range(25):
            _ = pool.get_all_status()
            _ = pool.get_workers()
            _ = pool.get_results()
            await asyncio.sleep(0)

    async def _waiter() -> None:
        for _ in range(5):
            await pool.wait_for()
            await asyncio.sleep(0.001)

    coros = [
        *(_spawner(i) for i in range(6)),
        *(_canceller() for _ in range(6)),
        *(_cancel_all_loop() for _ in range(3)),
        *(_resetter() for _ in range(3)),
        *(_reader() for _ in range(10)),
        *(_waiter() for _ in range(4)),
    ]
    await asyncio.wait_for(asyncio.gather(*coros), timeout=15.0)
    assert callback_errors == [], f"Errors in on_worker_event: {callback_errors!r}"

    await pool.reset()
    assert pool._workers == {}
    assert pool._tasks == {}
    assert pool._results == {}
    assert pool._next_id == 0

    wid = await pool.spawn("post-reset-check")
    results = await asyncio.wait_for(pool.wait_for([wid]), timeout=5.0)
    assert results[wid]["status"] == "complete"
