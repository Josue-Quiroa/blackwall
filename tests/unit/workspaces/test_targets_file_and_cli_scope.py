"""Unit tests for load_targets_file() and CLI --targets-file / --scope flags."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from pentestagent.interface.main import parse_arguments
from pentestagent.workspaces.validation import ScopeError, load_targets_file


class TestLoadTargetsFile:
    def test_parses_comments_blanks_and_deduplicates(self, tmp_path: Path):
        tf = tmp_path / "targets.txt"
        tf.write_text(
            "\n".join(
                [
                    "# Lab scope",
                    "192.168.128.134",
                    "192.168.128.134   # duplicate",
                    "  ",
                    "192.168.128.0/24  # subnet",
                    "DC01.Academy.Ninja.LAN",
                ]
            ),
            encoding="utf-8",
        )
        result = load_targets_file(tf)
        assert result == (
            "192.168.128.134",
            "192.168.128.0/24",
            "dc01.academy.ninja.lan",
        )

    def test_missing_file_fails_closed(self, tmp_path: Path):
        with pytest.raises(ScopeError, match="not found"):
            load_targets_file(tmp_path / "missing.txt")

    def test_empty_or_comments_only_fails_closed(self, tmp_path: Path):
        tf = tmp_path / "empty.txt"
        tf.write_text("# only comments\n   \n", encoding="utf-8")
        with pytest.raises(ScopeError):
            load_targets_file(tf)

    def test_invalid_entry_fails_closed(self, tmp_path: Path):
        tf = tmp_path / "bad.txt"
        tf.write_text("192.168.1.10\n../etc/passwd\n", encoding="utf-8")
        with pytest.raises(ScopeError, match="Invalid scope entry"):
            load_targets_file(tf)


class TestCLIScopeFlags:
    def test_run_parser_accepts_targets_file_and_scope(self):
        argv = [
            "pentestagent",
            "run",
            "--targets-file",
            "targets.txt",
            "--scope",
            "10.0.0.1,10.0.0.2",
            "--scope",
            "10.0.0.3",
            "Enumerate targets",
        ]
        with patch.object(sys, "argv", argv):
            _, args = parse_arguments()

        assert args.command == "run"
        assert args.targets_file == "targets.txt"
        assert args.scope == ["10.0.0.1,10.0.0.2", "10.0.0.3"]
        assert args.task == ["Enumerate targets"]

    def test_target_parser_accepts_file_flag(self):
        argv = ["pentestagent", "target", "--file", "targets.txt"]
        with patch.object(sys, "argv", argv):
            _, args = parse_arguments()

        assert args.command == "target"
        assert args.targets_file == "targets.txt"
