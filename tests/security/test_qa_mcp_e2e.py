"""Real-subprocess STDIO E2E tests (zero mocks) for mcp_servers/ad_guardian_mcp.py.

Spawns the real MCP server via ``sys.executable`` over binary STDIO pipes and validates:
1. Full JSON-RPC 2.0 handshake, tools/list, real tools/call round-trips, and clean EOF exit.
2. Malformed, truncated, invalid UTF-8, non-dict, and adversarial payloads without crashing.
3. Cancellation notifications and clean shutdown under EOF without hang or desync.
4. Hard termination while blocked on stdin and graceful exit on broken stdout pipe,
   verifying at the OS level that no orphan processes remain.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from tests.unit.mcp.test_ad_guardian_mcp_core import build_sample_audit_result

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SERVER_SCRIPT = REPO_ROOT / "mcp_servers" / "ad_guardian_mcp.py"
EXPECTED_TOOL_NAMES = [
    "adg_run_audit",
    "adg_list_findings",
    "adg_get_finding",
    "adg_suggest_remediation",
    "adg_attach_poc",
]


def _is_pid_alive(pid: int) -> bool:
    """Check at the OS level whether a process ID is still running."""
    if sys.platform == "win32":
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class _RealMcpProcess:
    """Bounded-timeout binary STDIO harness for a real ad_guardian_mcp subprocess."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        new_process_group: bool = False,
        use_stdout_reader: bool = True,
    ) -> None:
        self._tmp_path = tmp_path
        self._new_process_group = new_process_group
        self._use_stdout_reader = use_stdout_reader
        self._lines: queue.Queue[bytes | None] = queue.Queue()
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader: threading.Thread | None = None
        self._stderr_chunks: list[bytes] = []
        self._stderr_reader: threading.Thread | None = None

    @property
    def proc(self) -> subprocess.Popen[bytes]:
        assert self._proc is not None
        return self._proc

    @property
    def pid(self) -> int:
        return self.proc.pid

    def __enter__(self) -> "_RealMcpProcess":
        env = os.environ.copy()
        env["AD_GUARDIAN_WORKDIR"] = str(self._tmp_path / "adg_work")
        env["PENTESTAGENT_FACTS_DB"] = str(self._tmp_path / "facts.db")
        env["PYTHONUTF8"] = "1"
        env["PYTHONUNBUFFERED"] = "1"

        creationflags = 0
        if self._new_process_group and sys.platform == "win32":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

        self._proc = subprocess.Popen(
            [sys.executable, str(SERVER_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=str(REPO_ROOT),
            creationflags=creationflags,
        )

        if self._use_stdout_reader:
            self._reader = threading.Thread(
                target=self._drain_stdout, daemon=True, name="mcp-stdout-reader"
            )
            self._reader.start()

        self._stderr_reader = threading.Thread(
            target=self._drain_stderr, daemon=True, name="mcp-stderr-reader"
        )
        self._stderr_reader.start()
        return self

    def _drain_stdout(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            while True:
                line = self._proc.stdout.readline()
                if not line:
                    break
                self._lines.put(line)
        except (OSError, ValueError):
            pass
        finally:
            self._lines.put(None)

    def _drain_stderr(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        try:
            while True:
                chunk = self._proc.stderr.read(4096)
                if not chunk:
                    break
                self._stderr_chunks.append(chunk)
        except (OSError, ValueError):
            pass

    def send_raw(self, data: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def send_json(self, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        self.send_raw(encoded + b"\n")

    def read_json(self, timeout: float = 5.0) -> dict[str, Any]:
        try:
            raw = self._lines.get(timeout=timeout)
        except queue.Empty as exc:
            raise TimeoutError(
                f"Timed out after {timeout}s waiting for MCP stdout line"
            ) from exc
        if raw is None:
            raise EOFError("MCP stdout closed before expected response")
        parsed = json.loads(raw.decode("utf-8"))
        assert isinstance(parsed, dict)
        return parsed

    def close_stdin(self) -> None:
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            try:
                self.proc.stdin.close()
            except OSError:
                pass

    def close_stdout(self) -> None:
        if self.proc.stdout is not None and not self.proc.stdout.closed:
            try:
                self.proc.stdout.close()
            except OSError:
                pass

    def wait_exit(self, timeout: float = 5.0) -> int:
        rc = self.proc.wait(timeout=timeout)
        if self._reader is not None:
            self._reader.join(timeout=2.0)
        if self._stderr_reader is not None:
            self._stderr_reader.join(timeout=2.0)
        return rc

    def stderr_bytes(self) -> bytes:
        return b"".join(self._stderr_chunks)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._proc is None:
            return
        try:
            for stream in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                if stream is not None and not stream.closed:
                    try:
                        stream.close()
                    except OSError:
                        pass
            if self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
                    self._proc.wait(timeout=3.0)
        finally:
            if self._reader is not None:
                self._reader.join(timeout=2.0)
            if self._stderr_reader is not None:
                self._stderr_reader.join(timeout=2.0)


def _handshake(mcp: _RealMcpProcess) -> dict[str, Any]:
    mcp.send_json({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    init_resp = mcp.read_json(timeout=5.0)
    assert init_resp["jsonrpc"] == "2.0"
    assert init_resp["id"] == 1
    assert init_resp["result"]["protocolVersion"] == "2025-11-25"
    assert init_resp["result"]["serverInfo"]["name"] == "ad-guardian-mcp"
    assert "tools" in init_resp["result"]["capabilities"]
    return init_resp


class TestRealMcpSubprocessE2E:
    def test_e2e_handshake_tools_list_real_call_and_clean_eof(
        self, tmp_path: Path
    ) -> None:
        audit_path = tmp_path / "audit_result.json"
        audit_path.write_text(
            json.dumps(build_sample_audit_result(), ensure_ascii=False),
            encoding="utf-8",
        )

        with _RealMcpProcess(tmp_path) as mcp:
            pid = mcp.pid
            _handshake(mcp)

            # Notification must emit no response
            mcp.send_json({"jsonrpc": "2.0", "method": "notifications/initialized"})

            mcp.send_json({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            list_resp = mcp.read_json()
            assert list_resp["id"] == 2
            tools = list_resp["result"]["tools"]
            assert [t["name"] for t in tools] == EXPECTED_TOOL_NAMES
            for tool in tools:
                assert isinstance(tool["inputSchema"], dict)
                assert tool["inputSchema"]["type"] == "object"

            mcp.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "adg_run_audit",
                        "arguments": {"audit_result_path": str(audit_path)},
                    },
                }
            )
            run_resp = mcp.read_json()
            assert run_resp["id"] == 3
            run_payload = json.loads(run_resp["result"]["content"][0]["text"])
            assert run_payload["risk_score"] == 68

            mcp.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "adg_list_findings", "arguments": {}},
                }
            )
            findings_resp = mcp.read_json()
            assert findings_resp["id"] == 4
            findings_payload = json.loads(findings_resp["result"]["content"][0]["text"])
            assert findings_payload["count"] == 4

            mcp.close_stdin()
            rc = mcp.wait_exit(timeout=5.0)
            assert rc == 0
            assert mcp.stderr_bytes() == b""

        assert _is_pid_alive(pid) is False

    def test_e2e_malformed_incomplete_non_utf8_and_adversarial_payloads(
        self, tmp_path: Path
    ) -> None:
        with _RealMcpProcess(tmp_path) as mcp:
            pid = mcp.pid
            _handshake(mcp)

            # Blank and whitespace lines are ignored
            mcp.send_raw(b"\n")
            mcp.send_raw(b"   \r\n")

            # Truncated JSON -> -32700
            mcp.send_raw(b'{"jsonrpc":"2.0","id":10,"method":"tools/\n')
            err_trunc = mcp.read_json()
            assert err_trunc["error"]["code"] == -32700

            # Plain garbage -> -32700
            mcp.send_raw(b"not json at all\n")
            err_garbage = mcp.read_json()
            assert err_garbage["error"]["code"] == -32700

            # Invalid UTF-8 bytes -> -32700 (must not crash)
            mcp.send_raw(b"\xff\xfe\x80\x81\n")
            err_utf8 = mcp.read_json()
            assert err_utf8["error"]["code"] == -32700

            # Top-level non-dict JSON values are skipped without crashing
            mcp.send_raw(b"[1, 2, 3]\n")
            mcp.send_raw(b"42\n")
            mcp.send_raw(b"null\n")

            # Unknown method -> -32601
            mcp.send_json({"jsonrpc": "2.0", "id": 11, "method": "nonexistent/method"})
            err_method = mcp.read_json()
            assert err_method["id"] == 11
            assert err_method["error"]["code"] == -32601

            # Non-dict params -> -32602 (previously raised AttributeError)
            for idx, bad_params in enumerate(("bad", [1, 2], 123), start=12):
                mcp.send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": bad_params,
                    }
                )
                err_params = mcp.read_json()
                assert err_params["id"] == idx
                assert err_params["error"]["code"] == -32602

            # Missing tool name -> -32602
            mcp.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 15,
                    "method": "tools/call",
                    "params": {},
                }
            )
            err_missing_name = mcp.read_json()
            assert err_missing_name["id"] == 15
            assert err_missing_name["error"]["code"] == -32602

            # Falsy / non-dict arguments -> -32000 (not coerced to {})
            for idx, bad_args in enumerate(([], "bad"), start=16):
                mcp.send_json(
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {
                            "name": "adg_list_findings",
                            "arguments": bad_args,
                        },
                    }
                )
                err_args = mcp.read_json()
                assert err_args["id"] == idx
                assert err_args["error"]["code"] == -32000

            # PowerShell injection target -> -32000
            mcp.send_json(
                {
                    "jsonrpc": "2.0",
                    "id": 18,
                    "method": "tools/call",
                    "params": {
                        "name": "adg_run_audit",
                        "arguments": {"target": "dc01; calc.exe"},
                    },
                }
            )
            err_inj = mcp.read_json()
            assert err_inj["id"] == 18
            assert err_inj["error"]["code"] == -32000

            # Server remains alive and in sync
            mcp.send_json({"jsonrpc": "2.0", "id": 99, "method": "tools/list"})
            ok_resp = mcp.read_json()
            assert ok_resp["id"] == 99
            assert [t["name"] for t in ok_resp["result"]["tools"]] == EXPECTED_TOOL_NAMES

            # Incomplete JSON without trailing newline followed immediately by EOF
            mcp.send_raw(b'{"jsonrpc":"2.0","id":100')
            mcp.close_stdin()
            err_eof = mcp.read_json()
            assert err_eof["error"]["code"] == -32700

            rc = mcp.wait_exit(timeout=5.0)
            assert rc == 0
            assert mcp.stderr_bytes() == b""

        assert _is_pid_alive(pid) is False

    def test_e2e_cancellation_notification_and_eof_shutdown(
        self, tmp_path: Path
    ) -> None:
        with _RealMcpProcess(tmp_path) as mcp:
            pid = mcp.pid
            _handshake(mcp)

            mcp.send_json(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": 1, "reason": "user cancelled"},
                }
            )

            mcp.send_json({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            list_resp = mcp.read_json()
            assert list_resp["id"] == 2
            assert [t["name"] for t in list_resp["result"]["tools"]] == EXPECTED_TOOL_NAMES

            mcp.close_stdin()
            rc = mcp.wait_exit(timeout=5.0)
            assert rc == 0
            assert mcp.stderr_bytes() == b""

        assert _is_pid_alive(pid) is False

    def test_e2e_terminate_while_blocked_on_stdin_and_broken_stdout_pipe(
        self, tmp_path: Path
    ) -> None:
        # Sub-check A: hard terminate while blocked waiting on open stdin
        with _RealMcpProcess(tmp_path / "case_a", new_process_group=True) as mcp_a:
            pid_a = mcp_a.pid
            _handshake(mcp_a)
            assert _is_pid_alive(pid_a) is True
            mcp_a.proc.terminate()
            rc_a = mcp_a.wait_exit(timeout=5.0)
            assert rc_a is not None
        assert _is_pid_alive(pid_a) is False

        # Sub-check B: early broken stdout pipe exits cleanly with code 0
        with _RealMcpProcess(tmp_path / "case_b", use_stdout_reader=False) as mcp_b:
            pid_b = mcp_b.pid
            init_box: list[bytes] = []
            mcp_b.send_json({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            stdout_pipe = mcp_b.proc.stdout
            assert stdout_pipe is not None

            def _read_one_line() -> None:
                init_box.append(stdout_pipe.readline())

            one_shot = threading.Thread(target=_read_one_line, daemon=True)
            one_shot.start()
            one_shot.join(timeout=5.0)
            assert not one_shot.is_alive(), "Timed out waiting for initialize"
            assert init_box and json.loads(init_box[0].decode("utf-8"))["id"] == 1
            # No thread holds proc.stdout's lock; safe to close on Windows
            mcp_b.close_stdout()
            try:
                mcp_b.send_json({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            except OSError:
                pass
            mcp_b.close_stdin()
            rc_b = mcp_b.wait_exit(timeout=5.0)
            assert rc_b == 0
        assert _is_pid_alive(pid_b) is False
