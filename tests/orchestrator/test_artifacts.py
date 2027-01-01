"""TDD unit, security, and integration tests for orchestrator.artifacts."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from orchestrator.artifacts import (
    ArtifactMiddleware,
    ArtifactPolicy,
    ArtifactProcessResult,
    ArtifactStore,
    compute_command_hash,
    create_artifact_tools,
    extract_exit_code,
    grep_artifact,
    read_artifact_lines,
    sanitize_filename_segment,
    sanitize_output_text,
)
from orchestrator.contracts import CampaignRecord, TaskRecord
from orchestrator.db import OrchestratorDB
from orchestrator.state_machine import TaskStateMachine
from pentestagent.agents.base_agent import BaseAgent
from pentestagent.tools.executor import ToolExecutor
from pentestagent.tools.registry import Tool, ToolSchema, get_tool
from pentestagent.workspaces.validation import EXEMPT_LOCAL_TOOLS

from .conftest import make_task_spec


@pytest.fixture
def campaign_task(
    orch_db: OrchestratorDB,
    state_machine: TaskStateMachine,
    created_campaign: CampaignRecord,
) -> tuple[CampaignRecord, TaskRecord]:
    """Create and return a (campaign, task) pair in the ephemeral DB."""
    task = state_machine.create_task(
        created_campaign.id, make_task_spec(), task_id="task-art-1"
    )
    return created_campaign, task


@pytest.fixture
def artifact_store(orch_db: OrchestratorDB, tmp_path: Path) -> ArtifactStore:
    """Return an ArtifactStore rooted under tmp_path/ws."""
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    return ArtifactStore(orch_db, ws)


@pytest.fixture
def middleware(
    artifact_store: ArtifactStore, campaign_task: tuple[CampaignRecord, TaskRecord]
) -> ArtifactMiddleware:
    """Return an ArtifactMiddleware bound to the fixture campaign and task."""
    campaign, task = campaign_task
    return ArtifactMiddleware(
        artifact_store, campaign_id=campaign.id, task_id=task.id
    )


def _make_dummy_tool(name: str, output: str) -> Tool:
    async def _fn(arguments: dict[str, Any], runtime: Any) -> str:
        del arguments, runtime
        return output

    return Tool(
        name=name,
        description=f"Dummy tool {name}",
        schema=ToolSchema(
            properties={"command": {"type": "string"}},
            required=[],
        ),
        execute_fn=_fn,
    )


class _DummyAgent(BaseAgent):
    def get_system_prompt(self, mode: str = "agent") -> str:
        del mode
        return "system"


# ---------------------------------------------------------------------------
# Helpers: filename sanitization, text sanitization, hashes, exit codes
# ---------------------------------------------------------------------------


class TestPureHelpers:
    @pytest.mark.parametrize(
        "raw",
        [
            "../../evil",
            "..\\..\\win",
            'bad<>:"/\\|?*name',
            "CON",
            "nul",
            "LPT1",
            "com9.txt",
            "a\x00b",
            "",
            "...",
            "___",
        ],
    )
    def test_sanitize_filename_segment_windows_safe(self, raw: str) -> None:
        safe = sanitize_filename_segment(raw)
        assert safe
        assert ".." not in safe
        assert "\x00" not in safe
        for ch in '<>:"/\\|?*':
            assert ch not in safe
        stem = safe.split(".", 1)[0].upper()
        assert stem not in {
            "CON",
            "PRN",
            "AUX",
            "NUL",
            *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10)),
        }

    def test_sanitize_filename_segment_respects_max_length(self) -> None:
        safe = sanitize_filename_segment("x" * 200, max_length=32)
        assert 1 <= len(safe) <= 32

    def test_sanitize_output_text_handles_hostile_bytes_and_ansi(self) -> None:
        raw = b"ok\x00\xff\xfe\x1b[31mRED\x1b[0m\x1b[999BROKEN\x1b"
        cleaned = sanitize_output_text(raw, redact_secrets=True)
        assert "\x00" not in cleaned
        assert "\x1b" not in cleaned
        assert "RED" in cleaned
        assert "\ufffd" in cleaned

    def test_sanitize_output_text_handles_surrogates_and_none(self) -> None:
        assert sanitize_output_text(None) == ""
        cleaned = sanitize_output_text("hello\ud800world")
        assert "\ud800" not in cleaned
        json.dumps(cleaned)

    def test_compute_command_hash_is_deterministic_sha256(self) -> None:
        h1 = compute_command_hash("terminal", {"b": 2, "a": 1})
        h2 = compute_command_hash("terminal", {"a": 1, "b": 2})
        assert h1 == h2
        assert len(h1) == 64
        # Non-serializable fallback still produces a valid SHA-256
        h3 = compute_command_hash("terminal", {"obj": object()})
        assert len(h3) == 64

    def test_extract_exit_code_modes(self) -> None:
        assert extract_exit_code("Exit Code: 0\nfoo", explicit_exit_code=7) == 7
        assert extract_exit_code("Command: ls\nExit Code: 42\n--- stdout ---") == 42
        assert extract_exit_code("Command: ls\nExit Code: -1\n") == -1
        assert extract_exit_code("plain ok", success=True) == 0
        assert extract_exit_code("plain fail", success=False) == 1
        # bool must not be accepted as explicit_exit_code
        assert extract_exit_code("plain", success=True, explicit_exit_code=True) == 0  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Thresholds, inline pass-through, offload & preview structure
# ---------------------------------------------------------------------------


class TestArtifactMiddlewareThresholds:
    def test_small_output_passes_inline_without_disk_or_db(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
        orch_db: OrchestratorDB,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        payload = "line 1\nline 2\nline 3"
        res = middleware.process_output(
            tool_name="terminal", arguments={"command": "echo hi"}, output=payload
        )
        assert isinstance(res, ArtifactProcessResult)
        assert res.offloaded is False
        assert res.was_truncated is False
        assert res.artifact is None
        assert res.text == payload
        assert orch_db.list_artifacts(campaign.id, task_id=task.id) == []
        assert not (artifact_store.workspace_dir / "campaigns").exists()
        assert json.dumps(res.to_dict())

    def test_small_output_persisted_when_policy_enabled(
        self,
        orch_db: OrchestratorDB,
        tmp_path: Path,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        policy = ArtifactPolicy(persist_below_threshold=True)
        store = ArtifactStore(orch_db, tmp_path / "ws_forensic", policy=policy)
        mw = ArtifactMiddleware(store, campaign_id=campaign.id, task_id=task.id)

        payload = "small forensic output"
        res = mw.process_output(
            tool_name="terminal", arguments={"command": "id"}, output=payload
        )
        assert res.offloaded is False
        assert res.was_truncated is False
        assert res.artifact is not None
        assert res.text == payload
        saved = orch_db.get_artifact(res.artifact.id)
        assert saved is not None
        assert (store.workspace_dir / saved.file_path).read_text(
            encoding="utf-8"
        ) == payload

    def test_line_threshold_triggers_offload_and_preview_structure(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
        orch_db: OrchestratorDB,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        lines = [f"L{i:03d}" for i in range(1, 101)]  # 100 lines, < 3500 chars
        raw = "Command: scan\nExit Code: 3\n" + "\n".join(lines)
        res = middleware.process_output(
            tool_name="terminal", arguments={"command": "scan"}, output=raw
        )
        assert res.offloaded is True
        assert res.was_truncated is True
        assert res.artifact is not None
        art = res.artifact

        disk_path = artifact_store.workspace_dir / art.file_path
        disk_bytes = disk_path.read_bytes()
        assert art.sha256 == hashlib.sha256(disk_bytes).hexdigest()
        assert art.byte_size == len(disk_bytes)
        assert art.line_count == 102
        assert art.exit_code == 3
        assert art.command_hash == compute_command_hash("terminal", {"command": "scan"})
        assert orch_db.get_artifact(art.id) == art

        # Verify preview structure
        preview = res.text
        assert len(preview) <= artifact_store.policy.max_preview_chars
        assert art.id in preview
        assert "exit_code=3" in preview
        assert "lines=102" in preview
        assert f"bytes={len(disk_bytes)}" in preview
        # First 25 lines present (2 header + L001..L023)
        assert "Command: scan" in preview
        assert "L023" in preview
        assert "L024" not in preview
        # Explicit omission marker
        assert "omitted" in preview.lower()
        # Last 35 lines present (L066..L100)
        assert "L066" in preview
        assert "L100" in preview
        assert "L065" not in preview
        # Tool hints
        assert "grep_artifact" in preview
        assert "read_artifact_lines" in preview

    def test_char_threshold_single_long_line_offloads_without_duplication(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        # 40 lines, > 3500 chars total -> head(25) + tail(35) must NOT overlap
        lines = [f"ROW-{i:02d}-" + ("A" * 120) for i in range(1, 41)]
        raw = "\n".join(lines)
        assert len(raw) > 3500
        assert len(lines) <= 80

        res = middleware.process_output(
            tool_name="nmap", arguments={"target": "10.0.0.1"}, output=raw
        )
        assert res.offloaded is True
        assert res.artifact is not None
        assert len(res.text) <= artifact_store.policy.max_preview_chars
        assert "ROW-01-" in res.text
        assert "ROW-40-" in res.text
        # ROW-25 should appear at most once in the preview
        assert res.text.count("ROW-25-") <= 1

    def test_empty_and_exempt_tools_do_not_offload(
        self,
        middleware: ArtifactMiddleware,
        orch_db: OrchestratorDB,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        r_empty = middleware.process_output(
            tool_name="terminal", arguments={}, output=""
        )
        r_none = middleware.process_output(
            tool_name="terminal", arguments={}, output=None
        )
        huge = "X" * 10000
        r_grep = middleware.process_output(
            tool_name="grep_artifact", arguments={}, output=huge
        )
        r_read = middleware.process_output(
            tool_name="read_artifact_lines", arguments={}, output=huge
        )
        assert r_empty.offloaded is False and r_empty.text == ""
        assert r_none.offloaded is False and r_none.text == ""
        assert r_grep.offloaded is False and r_grep.artifact is None
        assert r_read.offloaded is False and r_read.artifact is None
        assert orch_db.list_artifacts(campaign.id, task_id=task.id) == []

    def test_structured_json_tool_inline_and_oversized_pretty_offload(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        # 1. query_facts 1-line valid JSON (~6,000 chars: >3500, <=12000) stays inline
        items_mid = [{"host": f"10.0.0.{i}", "note": "x" * 60} for i in range(68)]
        payload_mid = json.dumps(
            {"entity": "hosts", "count": len(items_mid), "items": items_mid},
            separators=(",", ":"),
        )
        assert "\n" not in payload_mid
        assert 3500 < len(payload_mid) <= 12000
        res_mid = middleware.process_output(
            tool_name="query_facts", arguments={"entity": "hosts"}, output=payload_mid
        )
        assert res_mid.offloaded is False
        assert res_mid.artifact is None
        assert res_mid.text == payload_mid

        # 2. query_facts 1-line valid JSON (~16,000 chars: >12000) offloads pretty-printed
        items_big = [{"host": f"10.1.0.{i}", "note": "y" * 80} for i in range(155)]
        payload_big = json.dumps(
            {"entity": "hosts", "count": len(items_big), "items": items_big},
            separators=(",", ":"),
        )
        assert "\n" not in payload_big
        assert len(payload_big) > 12000
        res_big = middleware.process_output(
            tool_name="query_facts", arguments={"entity": "hosts"}, output=payload_big
        )
        assert res_big.offloaded is True
        assert res_big.artifact is not None
        assert res_big.line_count > 10
        disk_text = (artifact_store.workspace_dir / res_big.artifact.file_path).read_text(
            encoding="utf-8"
        )
        assert "\n" in disk_text
        assert json.loads(disk_text)["count"] == len(items_big)
        grep_res = grep_artifact(artifact_store, res_big.artifact.id, "10.1.0.5", fixed_string=True)
        assert grep_res["ok"] is True
        assert grep_res["match_count"] >= 1
        read_res = read_artifact_lines(artifact_store, res_big.artifact.id, 1, 15)
        assert read_res["ok"] is True
        assert len(read_res["lines"]) == 15

        # 3. query_facts invalid/non-JSON 1-line text (~6,000 chars) falls back to normal offload
        bad_json = "NOT_JSON:" + ("Z" * 6000)
        res_bad = middleware.process_output(
            tool_name="query_facts", arguments={"entity": "hosts"}, output=bad_json
        )
        assert res_bad.offloaded is True
        assert res_bad.artifact is not None

        # 4. Non-exempt tool (terminal) returning 1-line JSON (~6,000 chars) still offloads
        res_term = middleware.process_output(
            tool_name="terminal", arguments={"command": "echo json"}, output=payload_mid
        )
        assert res_term.offloaded is True
        assert res_term.artifact is not None

    def test_secret_redaction_default_on_and_configurable_off(
        self,
        orch_db: OrchestratorDB,
        tmp_path: Path,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        fake_sk = "sk-1234567890abcdefghij"
        fake_jwt = (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9."
            "abcdefghijklmnopqrstuvwxyz012345"
        )
        fake_ntlm = "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        raw = "\n".join([f"token={fake_sk}", f"jwt={fake_jwt}", f"ntlm={fake_ntlm}", *(["pad"] * 90)])

        store_on = ArtifactStore(orch_db, tmp_path / "ws_on")
        mw_on = ArtifactMiddleware(store_on, campaign_id=campaign.id, task_id=task.id)
        res_on = mw_on.process_output(tool_name="terminal", arguments={}, output=raw)
        assert res_on.artifact is not None
        disk_on = (store_on.workspace_dir / res_on.artifact.file_path).read_text(
            encoding="utf-8"
        )
        assert fake_sk not in disk_on and fake_sk not in res_on.text
        assert fake_jwt not in disk_on and fake_jwt not in res_on.text
        assert fake_ntlm not in disk_on and fake_ntlm not in res_on.text

        store_off = ArtifactStore(
            orch_db,
            tmp_path / "ws_off",
            policy=ArtifactPolicy(redact_secrets=False),
        )
        mw_off = ArtifactMiddleware(store_off, campaign_id=campaign.id, task_id=task.id)
        res_off = mw_off.process_output(tool_name="terminal", arguments={}, output=raw)
        assert res_off.artifact is not None
        disk_off = (store_off.workspace_dir / res_off.artifact.file_path).read_text(
            encoding="utf-8"
        )
        assert fake_sk in disk_off

    def test_collision_same_step_and_tool_disambiguates_filename(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        raw1 = "\n".join([f"first-{i}" for i in range(100)])
        raw2 = "\n".join([f"second-{i}" for i in range(100)])
        res1 = middleware.process_output(
            tool_name="terminal", arguments={"i": 1}, output=raw1, step_number=5
        )
        res2 = middleware.process_output(
            tool_name="terminal", arguments={"i": 2}, output=raw2, step_number=5
        )
        assert res1.artifact is not None and res2.artifact is not None
        assert res1.artifact.file_path != res2.artifact.file_path
        p1 = artifact_store.workspace_dir / res1.artifact.file_path
        p2 = artifact_store.workspace_dir / res2.artifact.file_path
        assert "first-0" in p1.read_text(encoding="utf-8")
        assert "second-0" in p2.read_text(encoding="utf-8")

    def test_hostile_two_mb_single_line_preserved_on_disk_and_clipped_in_preview(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        prefix = "A" * 1_000_000
        needle = "NEEDLE_FLAG_98765"
        suffix = "B" * 1_000_000
        big_line = f"{prefix}{needle}{suffix}"
        assert len(big_line) > 2_000_000

        res = middleware.process_output(
            tool_name="curl", arguments={"url": "http://10.0.0.1"}, output=big_line
        )
        assert res.offloaded is True
        assert res.artifact is not None
        assert len(res.text) <= artifact_store.policy.max_preview_chars
        assert res.artifact.byte_size == len(big_line.encode("utf-8"))
        assert res.artifact.line_count == 1
        assert json.dumps(res.to_dict())

        # Needle is searchable on disk via grep_artifact and snippet is clipped
        hit = grep_artifact(artifact_store, res.artifact.id, needle, fixed_string=True)
        assert hit["ok"] is True
        assert hit["match_count"] == 1
        assert needle in hit["matches"][0]["text"]
        assert len(hit["matches"][0]["text"]) <= artifact_store.policy.grep_max_line_chars + 16


# ---------------------------------------------------------------------------
# Excavation tools: grep_artifact & read_artifact_lines
# ---------------------------------------------------------------------------


class TestGrepArtifact:
    def test_regex_fixed_string_caps_and_zero_matches(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        lines = [
            f"port {8000 + i}/tcp open http" if i % 2 == 0 else f"meta .*+?() line {i}"
            for i in range(150)
        ]
        res = middleware.process_output(
            tool_name="nmap", arguments={}, output="\n".join(lines)
        )
        assert res.artifact is not None
        art_id = res.artifact.id

        # Valid regex (matches 8000..8018 even ports -> 10 hits > max_matches=5)
        rx = grep_artifact(artifact_store, art_id, r"port 80[01]\d/tcp", max_matches=5)
        assert rx["ok"] is True
        assert rx["match_count"] == 5
        assert rx["truncated"] is True
        assert rx["total_lines"] == 150

        # fixed_string with metacharacters
        fx = grep_artifact(
            artifact_store, art_id, ".*+?()", max_matches=3, fixed_string=True
        )
        assert fx["ok"] is True
        assert fx["match_count"] == 3
        assert all(".*+?()" in m["text"] for m in fx["matches"])

        # Hard cap enforced
        capped = grep_artifact(artifact_store, art_id, "line", max_matches=9999)
        assert capped["ok"] is True
        assert capped["match_count"] <= artifact_store.policy.grep_max_matches_cap

        # Zero matches
        none = grep_artifact(artifact_store, art_id, "NO_SUCH_TOKEN_XYZ")
        assert none["ok"] is True
        assert none["match_count"] == 0
        assert none["matches"] == []

    def test_grep_fail_closed_errors(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        res = middleware.process_output(
            tool_name="terminal", arguments={}, output="\n".join(["alpha"] * 90)
        )
        assert res.artifact is not None
        art_id = res.artifact.id

        missing = grep_artifact(artifact_store, "art-missing", "alpha")
        assert missing["ok"] is False
        assert missing["error_code"] == "artifact_not_found"

        bad_rx = grep_artifact(artifact_store, art_id, "[unclosed")
        assert bad_rx["ok"] is False
        assert bad_rx["error_code"] == "invalid_regex"

        empty_pat = grep_artifact(artifact_store, art_id, "")
        assert empty_pat["ok"] is False
        assert empty_pat["error_code"] == "invalid_pattern"

        long_pat = grep_artifact(artifact_store, art_id, "a" * 300)
        assert long_pat["ok"] is False
        assert long_pat["error_code"] == "invalid_pattern"

        bad_max_bool = grep_artifact(
            artifact_store,
            art_id,
            "alpha",
            max_matches=True,  # type: ignore[arg-type]
        )
        assert bad_max_bool["ok"] is False
        assert bad_max_bool["error_code"] == "invalid_max_matches"

        bad_max_zero = grep_artifact(artifact_store, art_id, "alpha", max_matches=0)
        assert bad_max_zero["ok"] is False
        assert bad_max_zero["error_code"] == "invalid_max_matches"

    def test_grep_response_char_cap(
        self,
        orch_db: OrchestratorDB,
        tmp_path: Path,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        policy = ArtifactPolicy(grep_max_response_chars=1200, grep_max_line_chars=300)
        store = ArtifactStore(orch_db, tmp_path / "ws_cap", policy=policy)
        mw = ArtifactMiddleware(store, campaign_id=campaign.id, task_id=task.id)
        raw = "\n".join([f"HIT-{i:03d}-" + ("Z" * 280) for i in range(100)])
        res = mw.process_output(tool_name="terminal", arguments={}, output=raw)
        assert res.artifact is not None

        hit = grep_artifact(store, res.artifact.id, "HIT-", max_matches=100)
        assert hit["ok"] is True
        assert hit["truncated"] is True
        assert len(json.dumps(hit, ensure_ascii=False)) <= policy.grep_max_response_chars


class TestReadArtifactLines:
    def test_pagination_clamping_and_out_of_range(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        raw = "\n".join([f"row-{i}" for i in range(1, 201)])
        res = middleware.process_output(tool_name="terminal", arguments={}, output=raw)
        assert res.artifact is not None
        art_id = res.artifact.id

        p1 = read_artifact_lines(artifact_store, art_id, 1, 50)
        assert p1["ok"] is True
        assert p1["total_lines"] == 200
        assert p1["returned_lines"] == 50
        assert p1["clamped"] is False
        assert p1["has_more"] is True
        assert p1["lines"][0] == "1: row-1"
        assert p1["lines"][-1] == "50: row-50"

        # Strict 120-line clamp
        clamped = read_artifact_lines(artifact_store, art_id, 1, 500)
        assert clamped["ok"] is True
        assert clamped["returned_lines"] == 120
        assert clamped["end_line"] == 120
        assert clamped["clamped"] is True
        assert clamped["has_more"] is True

        # Beyond EOF returns empty list cleanly
        beyond = read_artifact_lines(artifact_store, art_id, 250, 260)
        assert beyond["ok"] is True
        assert beyond["total_lines"] == 200
        assert beyond["returned_lines"] == 0
        assert beyond["lines"] == []
        assert beyond["has_more"] is False

    def test_read_empty_file_and_invalid_ranges(
        self,
        artifact_store: ArtifactStore,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        art, _ = artifact_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=1,
            tool_name="empty",
            command_hash=compute_command_hash("empty", {}),
            exit_code=0,
            raw_output="",
        )
        empty = read_artifact_lines(artifact_store, art.id, 1, 10)
        assert empty["ok"] is True
        assert empty["total_lines"] == 0
        assert empty["lines"] == []
        assert empty["has_more"] is False

        for start, end in [
            (0, 5),
            (-1, 5),
            (10, 5),
            (True, 5),
            (1, False),
        ]:
            err = read_artifact_lines(artifact_store, art.id, start, end)  # type: ignore[arg-type]
            assert err["ok"] is False
            assert err["error_code"] == "invalid_range"


# ---------------------------------------------------------------------------
# Security: path confinement, traversal, symlinks, cross-campaign isolation
# ---------------------------------------------------------------------------


class TestArtifactSecurityConfinement:
    @pytest.mark.parametrize(
        "evil_tool",
        [
            "../../evil",
            "..\\..\\win",
            "CON",
            "NUL",
            "LPT1",
            "a:b*c?d<e>f|g",
        ],
    )
    def test_evil_tool_name_stays_confined(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
        campaign_task: tuple[CampaignRecord, TaskRecord],
        evil_tool: str,
    ) -> None:
        campaign, task = campaign_task
        raw = "\n".join(["line"] * 90)
        res = middleware.process_output(tool_name=evil_tool, arguments={}, output=raw)
        assert res.artifact is not None
        base_dir = artifact_store.campaign_artifacts_dir(campaign.id)
        resolved = (artifact_store.workspace_dir / res.artifact.file_path).resolve()
        assert resolved.is_relative_to(base_dir)
        assert task.id in resolved.parts

    def test_tampered_db_file_path_rejected_fail_closed(
        self,
        artifact_store: ArtifactStore,
        orch_db: OrchestratorDB,
        campaign_task: tuple[CampaignRecord, TaskRecord],
        tmp_path: Path,
    ) -> None:
        campaign, task = campaign_task
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("TOP_SECRET_VALUE\n", encoding="utf-8")

        art, _ = artifact_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=1,
            tool_name="terminal",
            command_hash=compute_command_hash("terminal", {}),
            exit_code=0,
            raw_output="\n".join(["ok"] * 90),
        )

        # Tamper directly in SQLite for both relative traversal and absolute outside path
        for evil_path in ["../../secret.txt", str(secret_file.resolve())]:
            with orch_db.transaction() as conn:
                conn.execute(
                    "UPDATE artifacts SET file_path = ? WHERE id = ?",
                    (evil_path, art.id),
                )
            g = grep_artifact(artifact_store, art.id, "TOP_SECRET")
            assert g["ok"] is False
            assert g["error_code"] == "path_confinement_violation"
            r = read_artifact_lines(artifact_store, art.id, 1, 10)
            assert r["ok"] is False
            assert r["error_code"] == "path_confinement_violation"

    def test_symlink_escape_rejected_fail_closed(
        self,
        artifact_store: ArtifactStore,
        orch_db: OrchestratorDB,
        campaign_task: tuple[CampaignRecord, TaskRecord],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        campaign, task = campaign_task
        secret_file = tmp_path / "outside_secret.log"
        secret_file.write_text("LEAK_SYMLINK\n", encoding="utf-8")

        art, _ = artifact_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=1,
            tool_name="terminal",
            command_hash=compute_command_hash("terminal", {}),
            exit_code=0,
            raw_output="initial\n",
        )
        base_dir = artifact_store.campaign_artifacts_dir(campaign.id)
        link_path = base_dir / task.id / "escape_link.log"
        link_path.parent.mkdir(parents=True, exist_ok=True)
        rel_link = f"campaigns/{campaign.id}/artifacts/{task.id}/escape_link.log"
        with orch_db.transaction() as conn:
            conn.execute(
                "UPDATE artifacts SET file_path = ? WHERE id = ?",
                (rel_link, art.id),
            )

        symlink_created = False
        try:
            os.symlink(secret_file, link_path)
            symlink_created = True
        except OSError:
            symlink_created = False

        if not symlink_created:
            # Deterministic fallback on non-admin Windows without Developer Mode
            link_path.write_text("placeholder\n", encoding="utf-8")
            real_resolve = Path.resolve

            def _fake_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "escape_link.log":
                    return secret_file.resolve(strict=strict)
                return real_resolve(self, strict=strict)

            monkeypatch.setattr(Path, "resolve", _fake_resolve)

        g = grep_artifact(artifact_store, art.id, "LEAK_SYMLINK")
        assert g["ok"] is False
        assert g["error_code"] == "path_confinement_violation"
        r = read_artifact_lines(artifact_store, art.id, 1, 5)
        assert r["ok"] is False
        assert r["error_code"] == "path_confinement_violation"

    def test_cross_campaign_isolation(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        res = middleware.process_output(
            tool_name="terminal", arguments={}, output="\n".join(["data"] * 90)
        )
        assert res.artifact is not None
        g = grep_artifact(
            artifact_store,
            res.artifact.id,
            "data",
            expected_campaign_id="camp-other",
        )
        assert g["ok"] is False
        assert g["error_code"] == "artifact_not_found"


# ---------------------------------------------------------------------------
# Opt-in integration with ToolExecutor and BaseAgent (legacy unaffected)
# ---------------------------------------------------------------------------


class TestBlackwallIntegration:
    def test_artifact_tools_are_exempt_from_scope_and_not_global(
        self,
        artifact_store: ArtifactStore,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, _ = campaign_task
        assert "grep_artifact" in EXEMPT_LOCAL_TOOLS
        assert "read_artifact_lines" in EXEMPT_LOCAL_TOOLS
        tools = create_artifact_tools(artifact_store, campaign_id=campaign.id)
        names = {t.name for t in tools}
        assert names == {"grep_artifact", "read_artifact_lines"}
        assert get_tool("grep_artifact") is None
        assert get_tool("read_artifact_lines") is None

    @pytest.mark.asyncio
    async def test_tool_executor_with_middleware_and_artifact_tools(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, _ = campaign_task
        big_output = "\n".join([f"line-{i}: secret_marker_{i}" for i in range(1, 121)])
        big_tool = _make_dummy_tool("big_scan", big_output)

        executor = ToolExecutor(
            runtime=None,  # type: ignore[arg-type]
            scope=["10.10.10.0/24"],
            output_middleware=middleware,
        )
        exec_res = await executor.execute(big_tool, {"command": "scan 10.10.10.10"})
        assert exec_res.success is True
        assert exec_res.result is not None
        assert "artifact_id=" in exec_res.result
        assert len(exec_res.result) <= artifact_store.policy.max_preview_chars

        # Extract artifact_id and query via isolated Tool instances with empty scope
        artifacts = artifact_store.db.list_artifacts(campaign.id)
        assert len(artifacts) == 1
        art_id = artifacts[0].id

        art_tools = {
            t.name: t
            for t in create_artifact_tools(artifact_store, campaign_id=campaign.id)
        }
        empty_scope_exec = ToolExecutor(
            runtime=None,  # type: ignore[arg-type]
            scope=[],
            output_middleware=middleware,
        )
        grep_res = await empty_scope_exec.execute(
            art_tools["grep_artifact"],
            {"artifact_id": art_id, "pattern": "secret_marker_99"},
        )
        assert grep_res.success is True
        assert grep_res.result is not None
        parsed_grep = json.loads(grep_res.result)
        assert parsed_grep["ok"] is True
        assert parsed_grep["match_count"] == 1

        read_res = await empty_scope_exec.execute(
            art_tools["read_artifact_lines"],
            {"artifact_id": art_id, "start_line": 10, "end_line": 15},
        )
        assert read_res.success is True
        assert read_res.result is not None
        parsed_read = json.loads(read_res.result)
        assert parsed_read["ok"] is True
        assert parsed_read["returned_lines"] == 6

    @pytest.mark.asyncio
    async def test_legacy_tool_executor_and_base_agent_unchanged(
        self,
        artifact_store: ArtifactStore,
        middleware: ArtifactMiddleware,
    ) -> None:
        big_output = "\n".join([f"legacy-{i}" for i in range(120)])
        big_tool = _make_dummy_tool("big_legacy", big_output)

        legacy_exec = ToolExecutor(
            runtime=None,  # type: ignore[arg-type]
            scope=["10.10.10.0/24"],
        )
        res = await legacy_exec.execute(big_tool, {"command": "echo 10.10.10.10"})
        assert res.success is True
        assert res.result == big_output
        assert not (artifact_store.workspace_dir / "campaigns").exists()

        # BaseAgent legacy vs middleware
        call = SimpleNamespace(
            id="tc-1",
            function=SimpleNamespace(name="big_legacy", arguments="{}"),
        )
        legacy_agent = _DummyAgent(
            llm=MagicMock(), tools=[big_tool], runtime=MagicMock()
        )
        legacy_agent.scope = ["10.10.10.0/24"]  # type: ignore[attr-defined]
        legacy_res = await legacy_agent._execute_single(0, call)
        assert legacy_res.success is True
        assert legacy_res.result == big_output

        mw_agent = _DummyAgent(
            llm=MagicMock(),
            tools=[big_tool],
            runtime=MagicMock(),
            output_middleware=middleware,
        )
        mw_agent.scope = ["10.10.10.0/24"]  # type: ignore[attr-defined]
        mw_res = await mw_agent._execute_single(0, call)
        assert mw_res.success is True
        assert mw_res.result is not None
        assert "artifact_id=" in mw_res.result


# ---------------------------------------------------------------------------
# Edge cases: atomic cleanup, clipping, timeouts, IO errors, validation
# ---------------------------------------------------------------------------


class TestArtifactEdgeCases:
    def test_sanitize_and_validation_edge_cases(self) -> None:
        from orchestrator.artifacts import _clip_line, _clip_match_snippet

        assert sanitize_filename_segment(12345) == "12345"  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_length"):
            sanitize_filename_segment("ok", max_length=0)
        assert sanitize_filename_segment("CON.txt", max_length=4) == "_CON"
        assert sanitize_filename_segment("___" * 10, max_length=5) == "tool"
        assert sanitize_output_text(12345) == "12345"  # type: ignore[arg-type]

        assert _clip_line("abcdef", 0) == ""
        assert _clip_line("abcdef", 3) == "abc"
        assert _clip_match_snippet("short", 0, 2, 20) == "short"
        assert _clip_match_snippet("x" * 50, 10, 12, 8) == "x" * 8
        assert _clip_match_snippet("x" * 50, 5, 45, 20).startswith("...")
        tail_snip = _clip_match_snippet("a" * 40 + "END", 40, 43, 20)
        assert tail_snip.endswith("END")

        from orchestrator.artifacts import (
            _normalize_tool_name_for_record,
            compute_command_hash,
        )

        assert _normalize_tool_name_for_record("   ") == "unknown_tool"
        assert _normalize_tool_name_for_record(99) == "99"  # type: ignore[arg-type]

        class _BoomEncoder:
            def __str__(self) -> str:
                return "boom-repr"

        # Verify deterministic fallback when json.dumps raises
        from unittest.mock import patch

        with patch("orchestrator.artifacts.json.dumps", side_effect=TypeError("no")):
            assert len(compute_command_hash("t", {"k": _BoomEncoder()})) == 64

    def test_atomic_write_closes_fd_and_removes_tmp_on_fdopen_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from orchestrator.artifacts import _atomic_write_bytes

        closed_fds: list[int] = []
        real_close = os.close

        def _spy_close(fd: int) -> None:
            closed_fds.append(fd)
            real_close(fd)

        def _boom(*args: Any, **kwargs: Any) -> Any:
            raise OSError("fdopen failed")

        monkeypatch.setattr(os, "close", _spy_close)
        monkeypatch.setattr(os, "fdopen", _boom)

        target = tmp_path / "out.log"
        with pytest.raises(OSError, match="fdopen failed"):
            _atomic_write_bytes(target, b"data")
        assert len(closed_fds) == 1
        assert list(tmp_path.glob("*.tmp")) == []

    def test_store_and_middleware_invalid_args_and_missing_file(
        self,
        artifact_store: ArtifactStore,
        orch_db: OrchestratorDB,
        campaign_task: tuple[CampaignRecord, TaskRecord],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        campaign, task = campaign_task
        with pytest.raises(ValueError, match="step_number"):
            artifact_store.save_artifact(
                campaign_id=campaign.id,
                task_id=task.id,
                step_number=-1,
                tool_name="t",
                command_hash=compute_command_hash("t", {}),
                exit_code=0,
                raw_output="x",
            )
        with pytest.raises(ValueError, match="exit_code"):
            artifact_store.save_artifact(
                campaign_id=campaign.id,
                task_id=task.id,
                step_number=0,
                tool_name="t",
                command_hash=compute_command_hash("t", {}),
                exit_code=True,  # type: ignore[arg-type]
                raw_output="x",
            )
        with pytest.raises(ValueError, match="initial_step"):
            ArtifactMiddleware(
                artifact_store,
                campaign_id=campaign.id,
                task_id=task.id,
                initial_step=-1,
            )
        mw = ArtifactMiddleware(
            artifact_store, campaign_id=campaign.id, task_id=task.id
        )
        with pytest.raises(ValueError, match="step_number"):
            mw.process_output(
                tool_name="t",
                arguments={},
                output="x" * 4000,
                step_number=True,  # type: ignore[arg-type]
            )

        # Invalid artifact_id
        assert grep_artifact(artifact_store, "", "a")["error_code"] == "invalid_artifact_id"
        assert (
            read_artifact_lines(artifact_store, "", 1, 5)["error_code"]
            == "invalid_artifact_id"
        )
        # Missing file on disk
        art, _ = artifact_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=1,
            tool_name="gone",
            command_hash=compute_command_hash("gone", {}),
            exit_code=0,
            raw_output="hello\n",
        )
        (artifact_store.workspace_dir / art.file_path).unlink()
        assert (
            grep_artifact(artifact_store, art.id, "hello")["error_code"]
            == "artifact_file_missing"
        )
        assert (
            read_artifact_lines(artifact_store, art.id, 1, 5)["error_code"]
            == "artifact_file_missing"
        )

        # Tampered campaign_id / empty file_path / resolve OSError
        art2, _ = artifact_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=2,
            tool_name="bad",
            command_hash=compute_command_hash("bad", {}),
            exit_code=0,
            raw_output="hello\n",
        )
        with orch_db.transaction() as conn:
            conn.execute(
                "UPDATE artifacts SET file_path = ? WHERE id = ?",
                ("bad\x00path", art2.id),
            )
        assert (
            grep_artifact(artifact_store, art2.id, "hello")["error_code"]
            == "path_confinement_violation"
        )

        real_resolve = Path.resolve

        def _fail_resolve(self: Path, strict: bool = False) -> Path:
            if "2_bad.log" in str(self):
                raise OSError("resolve boom")
            return real_resolve(self, strict=strict)

        with orch_db.transaction() as conn:
            conn.execute(
                "UPDATE artifacts SET file_path = ? WHERE id = ?",
                (art2.file_path, art2.id),
            )
        monkeypatch.setattr(Path, "resolve", _fail_resolve)
        assert (
            grep_artifact(artifact_store, art2.id, "hello")["error_code"]
            == "path_confinement_violation"
        )

    def test_preview_tiny_budget_and_grep_timeout_and_regex_chunked(
        self,
        orch_db: OrchestratorDB,
        tmp_path: Path,
        campaign_task: tuple[CampaignRecord, TaskRecord],
    ) -> None:
        campaign, task = campaign_task
        tiny_policy = ArtifactPolicy(max_preview_chars=80)
        tiny_store = ArtifactStore(orch_db, tmp_path / "ws_tiny", policy=tiny_policy)
        tiny_mw = ArtifactMiddleware(
            tiny_store, campaign_id=campaign.id, task_id=task.id
        )
        res = tiny_mw.process_output(
            tool_name="terminal", arguments={}, output="\n".join(["z"] * 100)
        )
        assert res.offloaded is True
        assert len(res.text) <= 80

        # Chunked regex search over long line (> 64 KB) + timeout
        store = ArtifactStore(orch_db, tmp_path / "ws_rx")
        long_line = ("a" * 70000) + "MARKER_777" + ("b" * 70000)
        art, _ = store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=1,
            tool_name="rx",
            command_hash=compute_command_hash("rx", {}),
            exit_code=0,
            raw_output=long_line,
        )
        rx_hit = grep_artifact(store, art.id, r"MARKER_\d+")
        assert rx_hit["ok"] is True
        assert rx_hit["match_count"] == 1

        # Timeout check with negative grep_timeout_sec (hits both line & chunk guards)
        timeout_store = ArtifactStore(
            orch_db,
            tmp_path / "ws_rx",
            policy=ArtifactPolicy(grep_timeout_sec=-1.0),
        )
        to_hit = grep_artifact(timeout_store, art.id, "MARKER")
        assert to_hit["ok"] is True
        assert to_hit.get("timed_out") is True
        assert to_hit["truncated"] is True

        # Tight grep_max_response_chars forces post-loop pattern shrink
        shrink_store = ArtifactStore(
            orch_db,
            tmp_path / "ws_rx",
            policy=ArtifactPolicy(grep_max_response_chars=180),
        )
        sh_hit = grep_artifact(shrink_store, art.id, "Q" * 100)
        assert sh_hit["ok"] is True
        assert len(json.dumps(sh_hit, ensure_ascii=False)) <= 180

        # Tight read_max_response_chars hits post-loop shrink safely
        tiny_read_store = ArtifactStore(
            orch_db,
            tmp_path / "ws_rx",
            policy=ArtifactPolicy(read_max_response_chars=450, read_max_line_chars=300),
        )
        cap_art, _ = tiny_read_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=2,
            tool_name="cap",
            command_hash=compute_command_hash("cap", {}),
            exit_code=0,
            raw_output="\n".join([f"R{i}-" + ("X" * 280) for i in range(20)]),
        )
        r_cap = read_artifact_lines(tiny_read_store, cap_art.id, 1, 20)
        assert r_cap["ok"] is True
        assert r_cap["truncated"] is True
        assert len(json.dumps(r_cap, ensure_ascii=False)) <= 450

    def test_grep_and_read_io_error_handled(
        self,
        artifact_store: ArtifactStore,
        campaign_task: tuple[CampaignRecord, TaskRecord],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        campaign, task = campaign_task
        art, _ = artifact_store.save_artifact(
            campaign_id=campaign.id,
            task_id=task.id,
            step_number=1,
            tool_name="io",
            command_hash=compute_command_hash("io", {}),
            exit_code=0,
            raw_output="abc\n",
        )
        import builtins

        real_open = builtins.open

        def _boom_open(file: Any, *args: Any, **kwargs: Any) -> Any:
            if "1_io.log" in str(file):
                raise OSError("disk read failed")
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", _boom_open)
        assert grep_artifact(artifact_store, art.id, "abc")["error_code"] == "io_error"
        assert (
            read_artifact_lines(artifact_store, art.id, 1, 2)["error_code"]
            == "io_error"
        )
