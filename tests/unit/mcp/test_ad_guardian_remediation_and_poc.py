"""Unit tests for adg_suggest_remediation and adg_attach_poc (Cycle 2).

Verifies fail-closed SHA-256 integrity checks, CRLF/LF and binary-star manifest
parsing, path traversal/symlink defense, zero remediation execution, canonical
external_ref persistence/deduplication in SQLite FactStore, and Markdown report
rendering. All tests run 100% offline.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from mcp_servers.ad_guardian_mcp import (
    AdGuardianConfig,
    AdGuardianService,
    IntegrityError,
    NotFoundError,
    ValidationError,
)
from pentestagent.store import FactStore, render_facts_markdown, set_facts_db_path
from tests.unit.mcp.test_ad_guardian_mcp_core import (
    DOMAIN_SID,
    build_sample_audit_result,
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _setup_audit_with_remediation(
    tmp_path: Path,
    *,
    rule_id: str = "AD-001",
    crlf_manifest: bool = False,
    star_prefix: bool = False,
    include_manifest: bool = True,
    remediate_text: str = "#Requires -Version 5.1\n# Remediación segura AD-001\nWrite-Host 'WhatIf'\n",
    rollback_text: str = "#Requires -Version 5.1\n# Reversión segura AD-001\nWrite-Host 'Rollback'\n",
) -> tuple[Path, Path, dict[str, Any]]:
    rem_dir = tmp_path / "remediation"
    rem_dir.mkdir(parents=True, exist_ok=True)
    rem_name = f"remediate_{rule_id}.ps1"
    rb_name = f"rollback_{rule_id}.ps1"
    rem_bytes = remediate_text.encode("utf-8")
    rb_bytes = rollback_text.encode("utf-8")
    (rem_dir / rem_name).write_bytes(rem_bytes)
    (rem_dir / rb_name).write_bytes(rb_bytes)
    rem_hash = _sha256_hex(rem_bytes)
    rb_hash = _sha256_hex(rb_bytes)

    audit = build_sample_audit_result()
    for finding in audit["findings"]:
        if finding["rule_id"] == rule_id and finding["remediation"] is not None:
            finding["remediation"]["script_file"] = rem_name
            finding["remediation"]["rollback_file"] = rb_name
            finding["remediation"]["script_sha256"] = rem_hash
            finding["remediation"]["rollback_sha256"] = rb_hash

    manifest_sep = " *" if star_prefix else "  "
    newline = "\r\n" if crlf_manifest else "\n"
    manifest_body = (
        f"{rem_hash}{manifest_sep}{rem_name}{newline}"
        f"{rb_hash}{manifest_sep}{rb_name}{newline}"
    )
    if include_manifest:
        manifest_bytes = manifest_body.encode("utf-8")
        (rem_dir / "manifest.sha256").write_bytes(manifest_bytes)
        audit["remediation_manifest"] = {
            "manifest_file": "manifest.sha256",
            "manifest_sha256": _sha256_hex(manifest_bytes),
            "generated_scripts": [
                {
                    "rule_id": rule_id,
                    "filename": rem_name,
                    "kind": "remediate",
                    "sha256": rem_hash,
                },
                {
                    "rule_id": rule_id,
                    "filename": rb_name,
                    "kind": "rollback",
                    "sha256": rb_hash,
                },
            ],
        }
    else:
        audit["remediation_manifest"] = {
            "manifest_file": None,
            "manifest_sha256": None,
            "generated_scripts": [],
        }

    audit_path = tmp_path / "audit_result.json"
    audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf-8")
    return audit_path, rem_dir, audit


class TestAdgSuggestRemediation:
    @pytest.mark.parametrize(
        ("crlf", "star"),
        [(False, False), (True, True)],
        ids=["lf-two-spaces", "crlf-star-prefix"],
    )
    def test_returns_verified_scripts_and_hitl_flags_never_executing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        crlf: bool,
        star: bool,
    ) -> None:
        audit_path, _, _ = _setup_audit_with_remediation(
            tmp_path, crlf_manifest=crlf, star_prefix=star
        )

        def forbid_exec(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("Subprocess/os.system must never be called")

        monkeypatch.setattr(subprocess, "run", forbid_exec)
        monkeypatch.setattr(os, "system", forbid_exec)

        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        service.run_audit(audit_result_path=str(audit_path))

        res = service.suggest_remediation("AD-001")

        assert res["execution_performed"] is False
        assert res["requires_human_review"] is True
        assert res["scripts_included"] is True
        assert res["integrity_verified"] is True
        assert "Remediación segura AD-001" in res["remediate_script_content"]
        assert "Reversión segura AD-001" in res["rollback_script_content"]
        assert res["remediation_plan"]["script_file"] == "remediate_AD-001.ps1"

    def test_tampered_remediate_rollback_or_manifest_fails_closed(
        self, tmp_path: Path
    ) -> None:
        # 1. Tamper remediate script by 1 byte
        d1 = tmp_path / "case_rem"
        audit_path, rem_dir, _ = _setup_audit_with_remediation(d1)
        svc = AdGuardianService(AdGuardianConfig(workdir=d1 / "work"))
        svc.run_audit(audit_result_path=str(audit_path))
        (rem_dir / "remediate_AD-001.ps1").write_bytes(b"TAMPERED!")
        with pytest.raises(IntegrityError, match="SHA-256"):
            svc.suggest_remediation("AD-001")

        # 2. Tamper rollback script by 1 byte
        d2 = tmp_path / "case_rb"
        audit_path2, rem_dir2, _ = _setup_audit_with_remediation(d2)
        svc2 = AdGuardianService(AdGuardianConfig(workdir=d2 / "work"))
        svc2.run_audit(audit_result_path=str(audit_path2))
        (rem_dir2 / "rollback_AD-001.ps1").write_bytes(b"TAMPERED!")
        with pytest.raises(IntegrityError, match="SHA-256"):
            svc2.suggest_remediation("AD-001")

        # 3. Tamper manifest.sha256
        d3 = tmp_path / "case_man"
        audit_path3, rem_dir3, _ = _setup_audit_with_remediation(d3)
        svc3 = AdGuardianService(AdGuardianConfig(workdir=d3 / "work"))
        svc3.run_audit(audit_result_path=str(audit_path3))
        (rem_dir3 / "manifest.sha256").write_text("0" * 64 + "  remediate_AD-001.ps1\n", encoding="utf-8")
        with pytest.raises(IntegrityError, match="manifest"):
            svc3.suggest_remediation("AD-001")

    def test_malformed_manifest_line_fails_closed(self, tmp_path: Path) -> None:
        audit_path, rem_dir, audit = _setup_audit_with_remediation(tmp_path)
        bad_manifest = b"NOT_A_VALID_SHA_LINE\n"
        (rem_dir / "manifest.sha256").write_bytes(bad_manifest)
        audit["remediation_manifest"]["manifest_sha256"] = _sha256_hex(bad_manifest)
        audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf-8")

        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        with pytest.raises(IntegrityError, match="Malformed"):
            svc.suggest_remediation("AD-001")

    @pytest.mark.parametrize(
        "bad_filename",
        [
            "../evil.ps1",
            "sub/remediate_AD-001.ps1",
            "sub\\remediate_AD-001.ps1",
            "C:\\Windows\\System32\\evil.ps1",
            "evil.ps1",
            "remediate_AD-001.ps1\x00.txt",
        ],
    )
    def test_path_traversal_filename_rejected(
        self, tmp_path: Path, bad_filename: str
    ) -> None:
        audit_path, _, audit = _setup_audit_with_remediation(tmp_path)
        for f in audit["findings"]:
            if f["rule_id"] == "AD-001":
                f["remediation"]["script_file"] = bad_filename
        audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf-8")

        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        with pytest.raises(ValidationError):
            svc.suggest_remediation("AD-001")

    def test_symlink_escape_rejected(self, tmp_path: Path) -> None:
        audit_path, rem_dir, _ = _setup_audit_with_remediation(tmp_path)
        outside = tmp_path / "outside.ps1"
        outside.write_text("# outside secret", encoding="utf-8")
        target_script = rem_dir / "remediate_AD-001.ps1"
        target_script.unlink()
        try:
            target_script.symlink_to(outside)
        except OSError:
            pytest.skip("Symlink creation not permitted on this Windows host")

        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        with pytest.raises((IntegrityError, ValidationError)):
            svc.suggest_remediation("AD-001")

    def test_missing_remediation_dir_returns_plan_with_warning(
        self, tmp_path: Path
    ) -> None:
        audit = build_sample_audit_result()
        audit_path = tmp_path / "standalone_audit.json"
        audit_path.write_text(json.dumps(audit, ensure_ascii=False), encoding="utf-8")

        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        res = svc.suggest_remediation("AD-001")
        assert res["execution_performed"] is False
        assert res["requires_human_review"] is True
        assert res["scripts_included"] is False
        assert res["integrity_verified"] is False
        assert res["warning"]
        assert "remediate_script_content" not in res
        assert res["remediation_plan"]["manual_steps"]

    def test_pass_rule_without_remediation_returns_cleanly(self, tmp_path: Path) -> None:
        audit_path, _, _ = _setup_audit_with_remediation(tmp_path)
        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        res = svc.suggest_remediation("AD-002")
        assert res["has_remediation"] is False
        assert res["execution_performed"] is False
        assert res["requires_human_review"] is True
        assert res["scripts_included"] is False


class TestAdgAttachPoc:
    @pytest.fixture
    def isolated_db(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        db_path = tmp_path / "facts.db"
        set_facts_db_path(db_path)
        monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(db_path))
        yield db_path
        set_facts_db_path(None)

    def test_attach_per_object_deduplicates_and_renders_report(
        self, tmp_path: Path, isolated_db: Path
    ) -> None:
        audit_path, _, _ = _setup_audit_with_remediation(tmp_path)
        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))
        obj_id = f"{DOMAIN_SID}-1101"

        first = svc.attach_poc(
            action="attach",
            rule_id="AD-001",
            object_id=obj_id,
            target="dc01.corp.local",
            verified=True,
            evidence_cmd="impacket-GetUserSPNs corp.local/user -dc-ip 10.10.0.10",
            evidence_output="ServicePrincipalName MSSQLSvc/sql01.corp.local:1433 found",
        )
        expected_ref = f"adg:{DOMAIN_SID}:AD-001:{obj_id}"
        assert first["external_ref"] == expected_ref
        assert first["finding"]["verified"] is True
        assert first["finding"]["source_tool"] == "ad-guardian"
        assert first["finding"]["status"] == "confirmed"

        # Re-attach updates in place without duplicating row
        second = svc.attach_poc(
            action="attach",
            rule_id="AD-001",
            object_id=obj_id,
            target="dc01.corp.local",
            verified=True,
            evidence_cmd="impacket-GetUserSPNs -request-user svc_sql",
            evidence_output="TGS-REP received (etype 23 RC4)",
        )
        assert second["finding"]["id"] == first["finding"]["id"]

        store = FactStore(isolated_db)
        rows = store.query_findings(external_ref=expected_ref)
        assert len(rows) == 1
        assert "etype 23" in (rows[0].evidence_output or "")

        # Verify get_finding enriches object with FactStore status
        detail = svc.get_finding("AD-001", object_id=obj_id)
        assert detail["affected_objects"][0]["fact_store_status"] == {
            "finding_id": first["finding"]["id"],
            "verified": True,
            "status": "confirmed",
        }

        # End-to-end report rendering check
        md = render_facts_markdown(store)
        assert "## Verified Findings" in md
        assert expected_ref in md
        assert "ad-guardian" in md
        assert "etype 23" in md

    def test_attach_domain_level_and_get_by_rule_prefix(
        self, tmp_path: Path, isolated_db: Path
    ) -> None:
        audit_path, _, _ = _setup_audit_with_remediation(tmp_path)
        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        domain_attach = svc.attach_poc(
            action="attach",
            rule_id="AD-007",
            verified=False,
            evidence_output="Pending manual validation of MAQ=10",
        )
        assert domain_attach["external_ref"] == f"adg:{DOMAIN_SID}:AD-007"
        assert domain_attach["finding"]["target"] == "corp.local"
        assert domain_attach["finding"]["status"] == "open"

        # Two objects under AD-001 retrieved together via rule prefix
        svc.attach_poc(
            action="attach",
            rule_id="AD-001",
            object_id=f"{DOMAIN_SID}-1101",
            verified=True,
            evidence_cmd="check-1",
        )
        svc.attach_poc(
            action="attach",
            rule_id="AD-001",
            object_id=f"{DOMAIN_SID}-1102",
            verified=False,
        )
        by_rule = svc.attach_poc(action="get", rule_id="AD-001")
        assert by_rule["count"] == 2
        exact = svc.attach_poc(
            action="get", rule_id="AD-001", object_id=f"{DOMAIN_SID}-1101"
        )
        assert exact["count"] == 1
        assert exact["findings"][0]["verified"] is True

    def test_attach_enforces_phase3_evidence_invariant_and_object_membership(
        self, tmp_path: Path, isolated_db: Path
    ) -> None:
        audit_path, _, _ = _setup_audit_with_remediation(tmp_path)
        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))

        with pytest.raises(ValidationError, match="evidence"):
            svc.attach_poc(
                action="attach",
                rule_id="AD-001",
                object_id=f"{DOMAIN_SID}-1101",
                verified=True,
                evidence_cmd="",
                evidence_output="",
            )

        with pytest.raises(NotFoundError, match="object_id"):
            svc.attach_poc(
                action="attach",
                rule_id="AD-001",
                object_id=f"{DOMAIN_SID}-9999",
                verified=True,
                evidence_cmd="echo proof",
            )

        assert FactStore(isolated_db).query_findings() == []


class TestAdgSuggestRemediationWireCap:
    def test_large_script_pair_is_omitted_under_512kb_jsonrpc_cap(
        self, tmp_path: Path
    ) -> None:
        from mcp_servers.ad_guardian_mcp import AdGuardianMCPServer

        big_rem = "# " + ("A" * (300 * 1024)) + "\n"
        big_rb = "# " + ("B" * (300 * 1024)) + "\n"
        audit_path, _, _ = _setup_audit_with_remediation(
            tmp_path, remediate_text=big_rem, rollback_text=big_rb
        )
        server = AdGuardianMCPServer(
            AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        )
        server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "adg_run_audit",
                    "arguments": {"audit_result_path": str(audit_path)},
                },
            }
        )
        rpc_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "adg_suggest_remediation",
                    "arguments": {"rule_id": "AD-001", "include_scripts": True},
                },
            }
        )
        assert rpc_resp is not None
        wire_bytes = (
            json.dumps(rpc_resp, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        assert len(wire_bytes) <= 512 * 1024

        payload = json.loads(rpc_resp["result"]["content"][0]["text"])
        assert payload["integrity_verified"] is True
        assert payload["execution_performed"] is False
        assert payload["requires_human_review"] is True
        assert payload["scripts_included"] is False
        assert payload["truncated_for_size"] is True
        assert "remediate_script_content" not in payload
        assert "rollback_script_content" not in payload
        assert "512" in payload.get("warning", "")

    def test_heavy_json_escaping_pair_is_omitted_under_512kb_cap(
        self, tmp_path: Path
    ) -> None:
        from mcp_servers.ad_guardian_mcp import AdGuardianMCPServer

        # ~180 KB raw per file with quotes/backslashes expands past 512 KB after double JSON escaping
        escaped_rem = "# " + ('\\"\\' * (60 * 1024)) + "\n"
        escaped_rb = "# " + ('\\"\\' * (60 * 1024)) + "\n"
        audit_path, _, _ = _setup_audit_with_remediation(
            tmp_path, remediate_text=escaped_rem, rollback_text=escaped_rb
        )
        server = AdGuardianMCPServer(
            AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        )
        server.dispatch_tool("adg_run_audit", {"audit_result_path": str(audit_path)})
        rpc_resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "adg_suggest_remediation",
                    "arguments": {"rule_id": "AD-001", "include_scripts": True},
                },
            }
        )
        assert rpc_resp is not None
        wire_bytes = (
            json.dumps(rpc_resp, ensure_ascii=False, separators=(",", ":")) + "\n"
        ).encode("utf-8")
        assert len(wire_bytes) <= 512 * 1024
        payload = json.loads(rpc_resp["result"]["content"][0]["text"])
        assert payload["scripts_included"] is False
        assert payload["truncated_for_size"] is True
        assert payload["integrity_verified"] is True

    def test_small_valid_script_pair_included_and_not_truncated(
        self, tmp_path: Path
    ) -> None:
        audit_path, _, _ = _setup_audit_with_remediation(tmp_path)
        svc = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        svc.run_audit(audit_result_path=str(audit_path))
        res = svc.suggest_remediation("AD-001", include_scripts=True)
        assert res["scripts_included"] is True
        assert res["truncated_for_size"] is False
        assert res["integrity_verified"] is True
        assert "remediate_script_content" in res
        assert "rollback_script_content" in res
