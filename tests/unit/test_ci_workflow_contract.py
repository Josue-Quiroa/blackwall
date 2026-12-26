"""Contract tests for .github/workflows/tests.yml CI quality and portability gates."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "tests.yml"
SHA_REF_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")

CORE_PYRIGHT_MODULES = (
    "mcp_servers/ad_guardian_mcp.py",
    "pentestagent/playbooks/ad_guardian_audit.py",
    "pentestagent/store/sqlite_store.py",
    "pentestagent/store/report.py",
    "pentestagent/tools/facts/__init__.py",
    "pentestagent/llm/budget.py",
    "pentestagent/llm/memory.py",
    "pentestagent/llm/utils.py",
    "pentestagent/mcp/mcp_rag_optimizer.py",
    "pentestagent/mcp/server/mcp_tools.py",
    "pentestagent/mcp/server/mcp_transport_streamable_http.py",
    "pentestagent/tools/notes/__init__.py",
    "pentestagent/workspaces/validation.py",
    "pentestagent/runtime/tool_server.py",
)


def _load_workflow() -> dict[str, Any]:
    return yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))


def test_unit_and_coverage_jobs_include_mcp_servers_cov() -> None:
    wf = _load_workflow()
    jobs = wf["jobs"]

    for job_name in ("unit-tests", "coverage-report"):
        steps = jobs[job_name]["steps"]
        pytest_runs = [s["run"] for s in steps if "run" in s and "pytest " in s["run"]]
        assert pytest_runs, f"{job_name} must run pytest"
        combined = "\n".join(pytest_runs)
        assert "--cov=pentestagent" in combined
        assert "--cov=mcp_servers" in combined


def test_lint_runs_blocking_ruff_on_pentestagent_and_mcp_servers() -> None:
    wf = _load_workflow()
    lint_steps = wf["jobs"]["lint"]["steps"]
    ruff_steps = [s for s in lint_steps if "run" in s and "ruff check" in s["run"]]
    assert ruff_steps, "lint job must run ruff check"
    ruff_step = ruff_steps[0]
    assert "pentestagent/" in ruff_step["run"]
    assert "mcp_servers/" in ruff_step["run"]
    assert ruff_step.get("continue-on-error") is not True


def test_blocking_pyright_step_checks_all_14_core_modules() -> None:
    wf = _load_workflow()
    found_step: dict[str, Any] | None = None
    for job in wf["jobs"].values():
        for step in job.get("steps", []):
            if "run" in step and "pyright " in step["run"]:
                found_step = step
                break
        if found_step is not None:
            break

    assert found_step is not None, "workflow must include a pyright step"
    assert found_step.get("continue-on-error") is not True
    run_cmd = found_step["run"]
    for mod in CORE_PYRIGHT_MODULES:
        assert mod in run_cmd, f"pyright step missing core module {mod}"


def test_windows_runner_present_and_ubuntu_matrix_preserved() -> None:
    wf = _load_workflow()
    jobs = wf["jobs"]

    unit_job = jobs["unit-tests"]
    assert unit_job["runs-on"] == "ubuntu-latest"
    assert unit_job["strategy"]["matrix"]["python-version"] == ["3.10", "3.11", "3.12"]

    win_jobs = [
        job for job in jobs.values() if job.get("runs-on") == "windows-latest"
    ]
    assert win_jobs, "workflow must include a windows-latest job"
    win_runs = "\n".join(
        s["run"] for s in win_jobs[0].get("steps", []) if "run" in s
    )
    assert "pytest tests/unit/ tests/security/" in win_runs
    assert "--cov=pentestagent" in win_runs
    assert "--cov=mcp_servers" in win_runs


def test_all_actions_are_pinned_to_full_commit_sha() -> None:
    wf = _load_workflow()
    uses_refs = [
        step["uses"]
        for job in wf["jobs"].values()
        for step in job.get("steps", [])
        if "uses" in step
    ]
    assert uses_refs
    for ref in uses_refs:
        assert SHA_REF_RE.match(ref), f"Action not pinned to 40-char SHA: {ref}"
