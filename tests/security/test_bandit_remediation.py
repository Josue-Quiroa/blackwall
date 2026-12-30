"""Regression tests for Bandit B202, B108, and B608 remediations."""

from __future__ import annotations

import io
import sqlite3
import tarfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from pentestagent.runtime.docker_runtime import DockerRuntime
from pentestagent.store.sqlite_store import FactStore
from pentestagent.workspaces.utils import import_workspace


def _build_tar_gz(archive_path: Path, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(archive_path, "w:gz") as tf:
        for info, payload in entries:
            if payload is not None:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            else:
                tf.addfile(info)
    return archive_path


def _file_entry(name: str, data: bytes) -> tuple[tarfile.TarInfo, bytes]:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.REGTYPE
    info.size = len(data)
    return info, data


# ---------------------------------------------------------------------------
# B202: Tar Slip (CWE-22) in pentestagent/workspaces/utils.py
# ---------------------------------------------------------------------------


class TestTarSlipRemediation:
    @pytest.mark.parametrize(
        "malicious_name",
        [
            "../evil.txt",
            "workspaces/demo/../../evil.txt",
            "/etc/evil",
            r"C:\evil.txt",
            "C:evil.txt",
        ],
    )
    def test_rejects_traversal_and_absolute_paths(
        self, tmp_path: Path, malicious_name: str
    ):
        archive = _build_tar_gz(
            tmp_path / "malicious.tar.gz",
            [
                _file_entry("workspaces/demo/meta.yaml", b"name: demo\n"),
                _file_entry(malicious_name, b"pwned"),
            ],
        )
        root = tmp_path / "ws_root"
        root.mkdir()

        with pytest.raises(ValueError):
            import_workspace(archive, root=root)

        assert not (root / "workspaces" / "demo").exists()
        assert not (root / "evil.txt").exists()
        assert not (tmp_path / "evil.txt").exists()

    @pytest.mark.parametrize(
        ("member_type", "link_name", "link_target"),
        [
            (tarfile.SYMTYPE, "workspaces/demo/escape", "../../outside.txt"),
            (tarfile.SYMTYPE, "workspaces/demo/escape_abs", "/etc/passwd"),
            (tarfile.LNKTYPE, "workspaces/demo/hard_escape", "../outside.txt"),
            (tarfile.LNKTYPE, "workspaces/demo/hard_abs", "/etc/passwd"),
        ],
    )
    def test_rejects_escaping_symlinks_and_hardlinks(
        self,
        tmp_path: Path,
        member_type: bytes,
        link_name: str,
        link_target: str,
    ):
        link_info = tarfile.TarInfo(name=link_name)
        link_info.type = member_type
        link_info.linkname = link_target

        archive = _build_tar_gz(
            tmp_path / "link_escape.tar.gz",
            [
                _file_entry("workspaces/demo/meta.yaml", b"name: demo\n"),
                (link_info, None),
            ],
        )
        root = tmp_path / "ws_root"
        root.mkdir()

        with pytest.raises(ValueError):
            import_workspace(archive, root=root)

        assert not (root / "workspaces" / "demo").exists()

    @pytest.mark.parametrize("special_type", [tarfile.FIFOTYPE, tarfile.CHRTYPE])
    def test_rejects_special_devices_and_fifos(
        self, tmp_path: Path, special_type: bytes
    ):
        special_info = tarfile.TarInfo(name="workspaces/demo/special")
        special_info.type = special_type
        if special_type == tarfile.CHRTYPE:
            special_info.devmajor = 1
            special_info.devminor = 3

        archive = _build_tar_gz(
            tmp_path / "special.tar.gz",
            [
                _file_entry("workspaces/demo/meta.yaml", b"name: demo\n"),
                (special_info, None),
            ],
        )
        root = tmp_path / "ws_root"
        root.mkdir()

        with pytest.raises(ValueError):
            import_workspace(archive, root=root)

        assert not (root / "workspaces" / "demo").exists()

    def test_legitimate_workspace_archive_imports_cleanly(self, tmp_path: Path):
        archive = _build_tar_gz(
            tmp_path / "valid.tar.gz",
            [
                _file_entry("workspaces/demo/meta.yaml", b"name: demo\n"),
                _file_entry("workspaces/demo/loot/info.txt", b"hello"),
            ],
        )
        root = tmp_path / "ws_root"
        root.mkdir()

        imported = import_workspace(archive, root=root)

        assert imported == "demo"
        assert (root / "workspaces" / "demo" / "meta.yaml").read_text(
            encoding="utf-8"
        ) == "name: demo\n"
        assert (root / "workspaces" / "demo" / "loot" / "info.txt").read_text(
            encoding="utf-8"
        ) == "hello"

    def test_fallback_without_data_filter_validates_and_extracts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.delattr(tarfile, "data_filter", raising=False)
        root = tmp_path / "ws_root"
        root.mkdir()

        bad_archive = _build_tar_gz(
            tmp_path / "bad_fallback.tar.gz",
            [
                _file_entry("workspaces/demo/meta.yaml", b"name: demo\n"),
                _file_entry("../evil.txt", b"pwned"),
            ],
        )
        with pytest.raises(ValueError):
            import_workspace(bad_archive, root=root)
        assert not (tmp_path / "evil.txt").exists()
        assert not (root / "workspaces" / "demo").exists()

        good_archive = _build_tar_gz(
            tmp_path / "good_fallback.tar.gz",
            [
                _file_entry("workspaces/demo/meta.yaml", b"name: demo\n"),
                _file_entry("workspaces/demo/loot/note.txt", b"safe"),
            ],
        )
        imported = import_workspace(good_archive, root=root)
        assert imported == "demo"
        assert (root / "workspaces" / "demo" / "loot" / "note.txt").read_text(
            encoding="utf-8"
        ) == "safe"


# ---------------------------------------------------------------------------
# B108: Predictable /tmp/page.html (CWE-377) in docker_runtime.py
# ---------------------------------------------------------------------------


class TestDockerTempFileRemediation:
    @pytest.mark.asyncio
    async def test_no_hardcoded_tmp_page_and_unique_paths_with_cleanup(self):
        fake_container = MagicMock()
        recorded_cmds: list[list[str]] = []
        created_paths: list[str] = []
        mktemp_templates: list[str] = []
        html_body = (
            b'<html><a href="https://example.com/a">A</a>'
            b'<a href="/login">Login</a></html>'
        )

        def _fake_exec_run(*args, **kwargs):
            cmd = kwargs.get("cmd") if "cmd" in kwargs else args[0]
            recorded_cmds.append(list(cmd))
            res = MagicMock()
            res.exit_code = 0
            if cmd[0] == "mktemp":
                mktemp_templates.append(cmd[2])
                idx = len(created_paths) + 1
                unique_path = f"/var/tmp/{cmd[2].replace('XXXXXX', f'rand{idx:02d}')}"
                created_paths.append(unique_path)
                res.output = (f"{unique_path}\n".encode(), b"")
            elif cmd[0] == "head":
                res.output = (html_body, b"")
            else:
                res.output = (b"", b"")
            return res

        fake_container.exec_run.side_effect = _fake_exec_run

        rt = DockerRuntime()
        rt.container = fake_container

        first = await rt.browser_action("navigate", url="https://example.com/1")
        second = await rt.browser_action("navigate", url="https://example.com/2")
        content = await rt.browser_action("get_content")
        links = await rt.browser_action("get_links")

        assert "error" not in first
        assert "error" not in second
        assert len(created_paths) == 2
        assert created_paths[0] != created_paths[1]
        assert mktemp_templates[0] != mktemp_templates[1]

        for cmd in recorded_cmds:
            assert "/tmp/page.html" not in " ".join(cmd)

        for path in created_paths:
            assert ["rm", "-f", "--", path] in recorded_cmds

        assert content == {"content": html_body.decode()}
        assert links == {
            "links": [
                {"href": "https://example.com/a", "text": ""},
                {"href": "/login", "text": ""},
            ]
        }

    @pytest.mark.asyncio
    async def test_cleanup_runs_when_head_returns_error(self):
        fake_container = MagicMock()
        recorded_cmds: list[list[str]] = []
        temp_path = "/var/tmp/pentestagent-page-err.abc123"

        def _fake_exec_run(*args, **kwargs):
            cmd = kwargs.get("cmd") if "cmd" in kwargs else args[0]
            recorded_cmds.append(list(cmd))
            res = MagicMock()
            if cmd[0] == "mktemp":
                res.exit_code = 0
                res.output = (f"{temp_path}\n".encode(), b"")
            elif cmd[0] == "head":
                res.exit_code = 1
                res.output = (b"", b"permission denied")
            else:
                res.exit_code = 0
                res.output = (b"", b"")
            return res

        fake_container.exec_run.side_effect = _fake_exec_run

        rt = DockerRuntime()
        rt.container = fake_container

        result = await rt.browser_action("navigate", url="https://example.com")

        assert "error" in result
        assert "permission denied" in result["error"]
        assert ["rm", "-f", "--", temp_path] in recorded_cmds

    @pytest.mark.asyncio
    async def test_cleanup_runs_when_head_raises_exception(self):
        fake_container = MagicMock()
        recorded_cmds: list[list[str]] = []
        temp_path = "/var/tmp/pentestagent-page-exc.def456"

        def _fake_exec_run(*args, **kwargs):
            cmd = kwargs.get("cmd") if "cmd" in kwargs else args[0]
            recorded_cmds.append(list(cmd))
            if cmd[0] == "head":
                raise RuntimeError("boom during read")
            res = MagicMock()
            res.exit_code = 0
            if cmd[0] == "mktemp":
                res.output = (f"{temp_path}\n".encode(), b"")
            else:
                res.output = (b"", b"")
            return res

        fake_container.exec_run.side_effect = _fake_exec_run

        rt = DockerRuntime()
        rt.container = fake_container

        result = await rt.browser_action("navigate", url="https://example.com")

        assert "error" in result
        assert "boom during read" in result["error"]
        assert ["rm", "-f", "--", temp_path] in recorded_cmds

    @pytest.mark.asyncio
    async def test_cleanup_runs_when_curl_fails(self):
        fake_container = MagicMock()
        recorded_cmds: list[list[str]] = []
        temp_path = "/var/tmp/pentestagent-page-curl.789xyz"

        def _fake_exec_run(*args, **kwargs):
            cmd = kwargs.get("cmd") if "cmd" in kwargs else args[0]
            recorded_cmds.append(list(cmd))
            res = MagicMock()
            if cmd[0] == "mktemp":
                res.exit_code = 0
                res.output = (f"{temp_path}\n".encode(), b"")
            elif cmd[0] == "curl":
                res.exit_code = 7
                res.output = (b"", b"failed to connect")
            else:
                res.exit_code = 0
                res.output = (b"", b"")
            return res

        fake_container.exec_run.side_effect = _fake_exec_run

        rt = DockerRuntime()
        rt.container = fake_container

        result = await rt.browser_action("navigate", url="https://example.com")

        assert result == {"error": "failed to connect"}
        assert ["rm", "-f", "--", temp_path] in recorded_cmds


# ---------------------------------------------------------------------------
# B608: Parameterized where_sql queries in pentestagent/store/sqlite_store.py
# ---------------------------------------------------------------------------


SQLI_PAYLOADS = [
    "' OR '1'='1",
    "'; DROP TABLE hosts; --",
    '"; DROP TABLE hosts; --',
    "' UNION SELECT 1,2,3,4,5 --",
    "admin'--",
    "10.0.0.1' OR 1=1 --",
]


class TestSqliteStoreSqliRemediation:
    def _seed_store(self, db_path: Path) -> FactStore:
        store = FactStore(db_path)
        store.upsert_host("10.0.0.1", os="linux", scope_tag="internal")
        store.upsert_host("10.0.0.2", os="windows", scope_tag="dmz")
        store.upsert_service("10.0.0.1", 22, proto="tcp", service="ssh")
        store.upsert_service("10.0.0.2", 443, proto="tcp", service="https")
        store.upsert_credential(
            "alice", "password", "[REDACTED]", source="spray", valid=True
        )
        store.upsert_credential(
            "bob", "token", "ref:vault/bob-tok", source="env", valid=False
        )
        store.upsert_finding(
            "Weak SSH config",
            "medium",
            "10.0.0.1",
            status="open",
            verified=True,
            evidence_cmd="ssh -v 10.0.0.1",
            source_tool="nmap",
            external_ref="FIND-1",
        )
        store.upsert_finding(
            "TLS 1.0 enabled",
            "low",
            "10.0.0.2",
            status="confirmed",
            verified=False,
            source_tool="sslscan",
            external_ref="FIND-2",
        )
        return store

    @pytest.mark.parametrize("payload", SQLI_PAYLOADS)
    def test_all_query_filters_treat_sqli_payloads_as_literals(
        self, tmp_path: Path, payload: str
    ):
        db_path = tmp_path / "facts.db"
        store = self._seed_store(db_path)

        assert store.query_hosts(host=payload) == []
        assert store.query_hosts(scope_tag=payload) == []
        assert store.query_hosts(host=payload, scope_tag=payload) == []

        assert store.query_services(host=payload) == []
        assert store.query_services(proto=payload) == []
        assert store.query_services(host=payload, port=22, proto=payload) == []
        with pytest.raises(ValueError, match="integer"):
            store.query_services(port=payload)  # type: ignore[arg-type]

        assert store.query_credentials(username=payload) == []
        assert store.query_credentials(secret_type=payload) == []
        assert store.query_credentials(source=payload) == []
        assert (
            store.query_credentials(
                username=payload, secret_type=payload, valid=True, source=payload
            )
            == []
        )

        assert store.query_findings(host=payload) == []
        assert store.query_findings(target=payload) == []
        assert store.query_findings(severity=payload) == []
        assert store.query_findings(external_ref=payload) == []
        assert store.query_findings(status=payload) == []
        assert store.query_findings(source_tool=payload) == []
        assert (
            store.query_findings(
                target=payload,
                severity=payload,
                verified=True,
                external_ref=payload,
                status=payload,
                source_tool=payload,
            )
            == []
        )

        assert store.get_summary() == {
            "hosts": 2,
            "services": 2,
            "credentials": 2,
            "findings_total": 2,
            "findings_verified": 1,
            "findings_unverified": 1,
        }

        conn = sqlite3.connect(str(db_path))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        finally:
            conn.close()
        assert {"hosts", "services", "credentials", "findings"}.issubset(tables)
