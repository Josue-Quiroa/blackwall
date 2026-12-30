"""Hypothesis property-based fuzz tests for orchestrator.artifacts."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from orchestrator.artifacts import (
    ArtifactMiddleware,
    ArtifactPolicy,
    ArtifactStore,
    compute_command_hash,
    grep_artifact,
    read_artifact_lines,
)
from orchestrator.contracts import CampaignSpec
from orchestrator.db import OrchestratorDB
from orchestrator.state_machine import TaskStateMachine

from .conftest import make_task_spec


def _setup_ephemeral(
    tmp_dir: Path, *, policy: ArtifactPolicy | None = None
) -> tuple[OrchestratorDB, ArtifactStore, ArtifactMiddleware, str, str]:
    db = OrchestratorDB(tmp_dir / "orch.db")
    camp = db.create_campaign(
        CampaignSpec(
            name="ArtifactProp",
            objective="Fuzz artifact storage and excavation tools.",
            target_scope=["10.0.0.1"],
            max_cost_usd=10.0,
        )
    )
    sm = TaskStateMachine(db)
    task = sm.create_task(camp.id, make_task_spec(), task_id="task-prop")
    ws = tmp_dir / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    store = ArtifactStore(db, ws, policy=policy)
    mw = ArtifactMiddleware(store, campaign_id=camp.id, task_id=task.id)
    return db, store, mw, camp.id, task.id


_hostile_raw = st.one_of(
    st.binary(min_size=0, max_size=5000),
    st.text(
        alphabet=st.characters(
            blacklist_categories=(),
        ),
        min_size=0,
        max_size=5000,
    ),
    st.just(b"\xff\xfe\x00\x1b[31m\x1b[999" + (b"A" * 5000)),
    st.just("X" * 1_050_000),
)


class TestArtifactProperties:
    @staticmethod
    @settings(max_examples=25, deadline=None)
    @given(raw=_hostile_raw)
    def test_prop_hostile_outputs_never_crash_and_respect_ceiling(
        raw: str | bytes,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, store, mw, _, _ = _setup_ephemeral(Path(tmp))
            try:
                res = mw.process_output(
                    tool_name="terminal", arguments={"cmd": "fuzz"}, output=raw
                )
                serialized = json.dumps(res.to_dict(), ensure_ascii=False)
                assert isinstance(serialized, str)
                if res.offloaded:
                    assert res.artifact is not None
                    assert len(res.text) <= store.policy.max_preview_chars
                    disk_bytes = (store.workspace_dir / res.artifact.file_path).read_bytes()
                    assert res.artifact.byte_size == len(disk_bytes)
                    assert res.artifact.sha256 == hashlib.sha256(disk_bytes).hexdigest()
            finally:
                db.close()

    @staticmethod
    @settings(max_examples=40, deadline=None)
    @given(
        tool_name=st.one_of(
            st.text(min_size=0, max_size=250),
            st.sampled_from(
                [
                    "../../etc/passwd",
                    "..\\..\\windows\\system32",
                    "CON",
                    "PRN",
                    "AUX",
                    "NUL",
                    "COM1",
                    "LPT9",
                    'a<b>c:d"e/f\\g|h?i*j',
                    "\x00\x01\x02",
                ]
            ),
        )
    )
    def test_prop_tool_name_sanitization_windows_safe_and_confined(
        tool_name: str,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, store, mw, camp_id, _ = _setup_ephemeral(Path(tmp))
            try:
                payload = "\n".join([f"line-{i}" for i in range(95)])
                res = mw.process_output(
                    tool_name=tool_name, arguments={}, output=payload
                )
                assert res.offloaded is True
                assert res.artifact is not None
                assert 1 <= len(res.artifact.tool_name) <= 100
                base_dir = store.campaign_artifacts_dir(camp_id)
                resolved = (store.workspace_dir / res.artifact.file_path).resolve()
                assert resolved.is_relative_to(base_dir)
                assert resolved.is_file()
                filename = resolved.name
                for ch in '<>:"/\\|?*':
                    assert ch not in filename
                assert "\x00" not in filename
            finally:
                db.close()

    @staticmethod
    @settings(max_examples=30, deadline=None)
    @given(
        pattern=st.text(min_size=0, max_size=320),
        fixed_string=st.booleans(),
        max_matches=st.one_of(st.integers(min_value=-5, max_value=200), st.booleans()),
    )
    def test_prop_grep_arbitrary_patterns_never_crash_and_bounded(
        pattern: str, fixed_string: bool, max_matches: int
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, store, _, camp_id, task_id = _setup_ephemeral(Path(tmp))
            try:
                content = "\n".join([f"entry-{i}: " + ("Q" * 400) for i in range(60)])
                art, _ = store.save_artifact(
                    campaign_id=camp_id,
                    task_id=task_id,
                    step_number=1,
                    tool_name="fuzz",
                    command_hash=compute_command_hash("fuzz", {}),
                    exit_code=0,
                    raw_output=content,
                )
                resp = grep_artifact(
                    store,
                    art.id,
                    pattern,
                    max_matches=max_matches,
                    fixed_string=fixed_string,
                )
                serialized = json.dumps(resp, ensure_ascii=False)
                assert len(serialized) <= store.policy.grep_max_response_chars + 256
                if resp["ok"]:
                    assert resp["match_count"] <= store.policy.grep_max_matches_cap
                    assert len(resp["matches"]) == resp["match_count"]
            finally:
                db.close()

    @staticmethod
    @settings(max_examples=30, deadline=None)
    @given(
        start_line=st.integers(min_value=-10, max_value=500),
        end_line=st.integers(min_value=-10, max_value=1000),
    )
    def test_prop_read_lines_arbitrary_ranges_never_crash_and_capped(
        start_line: int, end_line: int
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db, store, _, camp_id, task_id = _setup_ephemeral(Path(tmp))
            try:
                content = "\n".join([f"L{i}-" + ("M" * 600) for i in range(1, 161)])
                art, _ = store.save_artifact(
                    campaign_id=camp_id,
                    task_id=task_id,
                    step_number=1,
                    tool_name="fuzz_read",
                    command_hash=compute_command_hash("fuzz_read", {}),
                    exit_code=0,
                    raw_output=content,
                )
                resp = read_artifact_lines(store, art.id, start_line, end_line)
                serialized = json.dumps(resp, ensure_ascii=False)
                assert len(serialized) <= store.policy.read_max_response_chars + 256
                if resp["ok"]:
                    assert len(resp["lines"]) <= store.policy.read_max_lines
                    assert resp["returned_lines"] == len(resp["lines"])
            finally:
                db.close()
