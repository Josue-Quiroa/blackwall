"""Unit tests for core ad-guardian MCP tools (Cycle 1).

Covers schema v1.0.0 validation, adg_run_audit (3 mutually exclusive modes,
anti-parameter injection, argv-only execution, timeouts), adg_list_findings,
and adg_get_finding (canonical external_ref, pagination, byte-size guard).
All tests run 100% offline with mocked subprocess calls.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from mcp_servers import ad_guardian_mcp
from mcp_servers.ad_guardian_mcp import (
    MAX_GET_FINDING_BYTES,
    MAX_JSON_FILE_BYTES,
    RULE_IDS,
    AdGuardianConfig,
    AdGuardianError,
    AdGuardianMCPServer,
    AdGuardianService,
    ValidationError,
    build_external_ref,
    validate_live_target,
)
from pentestagent.store import set_facts_db_path

DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
AUDIT_ID = "11111111-1111-4111-8111-111111111111"
SNAPSHOT_ID = "22222222-2222-4222-8222-222222222222"


def build_remediation_plan(
    rule_id: str,
    *,
    script_sha256: str | None = "a" * 64,
    rollback_sha256: str | None = "b" * 64,
    tier: str = "quick_win",
) -> dict[str, Any]:
    return {
        "tier": tier,
        "breaking_change_risk": "low",
        "breaking_change_explanation": "Bajo riesgo operativo al habilitar cifrado AES.",
        "prerequisites": ["Backup de configuración previa"],
        "manual_steps": ["Revisar cuentas afectadas antes de aplicar cambios."],
        "script_file": f"remediate_{rule_id}.ps1",
        "rollback_file": f"rollback_{rule_id}.ps1",
        "script_sha256": script_sha256,
        "rollback_sha256": rollback_sha256,
        "preview_command": f".\\remediate_{rule_id}.ps1 -WhatIf",
        "verification_steps": ["Ejecutar nueva auditoría de solo lectura."],
    }


def build_sample_audit_result(
    *,
    audit_id: str = AUDIT_ID,
    domain_sid: str = DOMAIN_SID,
    domain_dns_root: str = "corp.local",
    extra_ad001_objects: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a realistic AuditResult matching contracts/schema.json v1.0.0."""
    ad001_objects: list[dict[str, Any]] = [
        {
            "id": f"{domain_sid}-1101",
            "display_name": "svc_sql",
            "distinguished_name": "CN=svc_sql,OU=Services,DC=corp,DC=local",
            "object_type": "user",
            "risk_tag": "privileged_rc4_only",
            "evidence": {
                "sam_account_name": "svc_sql",
                "is_privileged": True,
                "aes_enabled": False,
                "service_principal_names": ["MSSQLSvc/sql01.corp.local:1433"],
            },
        },
        {
            "id": f"{domain_sid}-1102",
            "display_name": "svc_web",
            "distinguished_name": "CN=svc_web,OU=Services,DC=corp,DC=local",
            "object_type": "user",
            "risk_tag": "standard_rc4_only",
            "evidence": {
                "sam_account_name": "svc_web",
                "is_privileged": False,
                "aes_enabled": False,
                "service_principal_names": ["HTTP/web01.corp.local"],
            },
        },
    ]
    if extra_ad001_objects:
        ad001_objects.extend(extra_ad001_objects)

    findings: list[dict[str, Any]] = [
        {
            "rule_id": "AD-001",
            "title": "Cuentas de usuario con SPN expuestas a Kerberoasting",
            "status": "fail",
            "severity": "critical",
            "category": "Credenciales y Delegación Kerberos",
            "mitre_attack": ["T1558.003"],
            "affected_count": len(ad001_objects),
            "risk_contribution": 25.0,
            "executive_summary": "Existen cuentas con SPN sin AES.",
            "technical_details": "Las cuentas listadas permiten solicitar TGS RC4.",
            "affected_objects": ad001_objects,
            "remediation": build_remediation_plan("AD-001", tier="sensitive_change"),
        },
        {
            "rule_id": "AD-002",
            "title": "Cuentas sin preautenticación Kerberos (AS-REP Roasting)",
            "status": "pass",
            "severity": "info",
            "category": "Credenciales y Delegación Kerberos",
            "mitre_attack": ["T1558.004"],
            "affected_count": 0,
            "risk_contribution": 0.0,
            "executive_summary": "Sin hallazgos.",
            "technical_details": "No hay cuentas con DONT_REQ_PREAUTH.",
            "affected_objects": [],
            "remediation": None,
        },
        {
            "rule_id": "AD-003",
            "title": "Firma SMB/LDAP ausente en Controladores de Dominio",
            "status": "indeterminate",
            "severity": "medium",
            "category": "Hardening de Controladores de Dominio",
            "mitre_attack": ["T1557.001"],
            "affected_count": 1,
            "risk_contribution": 0.0,
            "executive_summary": "Sonda LDAP incompleta.",
            "technical_details": "No se pudo verificar channel binding en dc01.",
            "affected_objects": [
                {
                    "id": f"{domain_sid}-1000",
                    "display_name": "DC01",
                    "distinguished_name": "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
                    "object_type": "domain_controller",
                    "risk_tag": "ldap_signing_unknown",
                    "evidence": {"hostname": "dc01.corp.local"},
                }
            ],
            "remediation": None,
        },
        {
            "rule_id": "AD-004",
            "title": "Print Spooler activo en Controladores de Dominio",
            "status": "fail",
            "severity": "high",
            "category": "Hardening de Controladores de Dominio",
            "mitre_attack": ["T1068"],
            "affected_count": 1,
            "risk_contribution": 12.0,
            "executive_summary": "Spooler habilitado en DC01.",
            "technical_details": "Servicio Spooler en ejecución en dc01.corp.local.",
            "affected_objects": [
                {
                    "id": f"{domain_sid}-1000",
                    "display_name": "DC01",
                    "distinguished_name": "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
                    "object_type": "domain_controller",
                    "risk_tag": "spooler_running",
                    "evidence": {"hostname": "dc01.corp.local", "status": "running"},
                }
            ],
            "remediation": build_remediation_plan("AD-004"),
        },
        {
            "rule_id": "AD-005",
            "title": "Delegación sin restricciones (Unconstrained Delegation)",
            "status": "pass",
            "severity": "info",
            "category": "Credenciales y Delegación Kerberos",
            "mitre_attack": ["T1558"],
            "affected_count": 0,
            "risk_contribution": 0.0,
            "executive_summary": "Sin equipos no-DC con delegación sin restricciones.",
            "technical_details": "Evaluación completada sin hallazgos.",
            "affected_objects": [],
            "remediation": None,
        },
        {
            "rule_id": "AD-006",
            "title": "Cuentas privilegiadas inactivas o con contraseñas antiguas",
            "status": "pass",
            "severity": "info",
            "category": "Higiene de Identidades",
            "mitre_attack": ["T1078.002"],
            "affected_count": 0,
            "risk_contribution": 0.0,
            "executive_summary": "Sin hallazgos.",
            "technical_details": "Cuentas privilegiadas activas y rotadas.",
            "affected_objects": [],
            "remediation": None,
        },
        {
            "rule_id": "AD-007",
            "title": "Política de contraseñas de dominio o MAQ permisiva",
            "status": "fail",
            "severity": "medium",
            "category": "Políticas de Dominio",
            "mitre_attack": ["T1110.003"],
            "affected_count": 0,
            "risk_contribution": 8.0,
            "executive_summary": "ms-DS-MachineAccountQuota permite alta de equipos.",
            "technical_details": "MAQ=10 y longitud mínima de contraseña=8.",
            "affected_objects": [],
            "remediation": build_remediation_plan("AD-007"),
        },
        {
            "rule_id": "AD-008",
            "title": "ACLs peligrosas sobre objetos críticos",
            "status": "fail",
            "severity": "high",
            "category": "Delegación y Permisos (ACLs) en Active Directory",
            "mitre_attack": ["T1003.006", "T1222.001"],
            "affected_count": 1,
            "risk_contribution": 15.0,
            "executive_summary": "GenericAll sobre grupo privilegiado.",
            "technical_details": "svc_helpdesk posee GenericAll sobre Domain Admins.",
            "affected_objects": [
                {
                    "id": f"{domain_sid}-1200::CN=Domain Admins,CN=Users,DC=corp,DC=local",
                    "display_name": "svc_helpdesk -> Domain Admins",
                    "distinguished_name": "CN=Domain Admins,CN=Users,DC=corp,DC=local",
                    "object_type": "acl_entry",
                    "risk_tag": "generic_all_tier0",
                    "evidence": {"trustee_sid": f"{domain_sid}-1200"},
                }
            ],
            "remediation": build_remediation_plan("AD-008", tier="sensitive_change"),
        },
    ]

    return {
        "schema_type": "audit_result",
        "schema_version": "1.0.0",
        "metadata": {
            "audit_id": audit_id,
            "engine_version": "1.0.0",
            "analyzed_at_utc": "2026-12-26T15:00:00Z",
            "snapshot_id": SNAPSHOT_ID,
            "snapshot_collected_at_utc": "2026-12-26T14:55:00Z",
            "domain_dns_root": domain_dns_root,
            "domain_netbios_name": "CORP",
            "domain_sid": domain_sid,
            "functional_level_name": "Windows2016Domain",
            "language": "es",
        },
        "summary": {
            "risk_score": 68,
            "risk_level": "high",
            "coverage_confidence": "partial",
            "score_breakdown": {
                "raw_exposure": 60.0,
                "normalized_score": 68.0,
                "floor_applied": 0,
                "critical_count": 1,
                "high_count": 2,
                "medium_count": 1,
                "low_count": 0,
                "info_count": 3,
                "rules_passed": 3,
                "rules_failed": 4,
                "rules_indeterminate": 1,
            },
            "quick_wins_count": 2,
            "sensitive_changes_count": 2,
            "collector_warnings": [],
            "executive_highlights": ["Kerberoasting crítico en cuentas con SPN."],
        },
        "findings": findings,
        "remediation_manifest": {
            "manifest_file": "manifest.sha256",
            "manifest_sha256": None,
            "generated_scripts": [],
        },
    }


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


class TestValidationHelpers:
    def test_build_external_ref_per_object_and_domain_level(self) -> None:
        assert (
            build_external_ref(DOMAIN_SID, "AD-001", f"{DOMAIN_SID}-1101")
            == f"adg:{DOMAIN_SID}:AD-001:{DOMAIN_SID}-1101"
        )
        assert (
            build_external_ref(DOMAIN_SID, "AD-007")
            == f"adg:{DOMAIN_SID}:AD-007"
        )

    @pytest.mark.parametrize(
        "target",
        [
            "10.10.0.10",
            "2001:db8::10",
            "dc01.corp.local",
            "DC01",
            "dc-01.sub.example.com",
        ],
    )
    def test_validate_live_target_accepts_valid_hosts(self, target: str) -> None:
        assert validate_live_target(target) == target

    @pytest.mark.parametrize(
        "bad_target",
        [
            "",
            "   ",
            "-Server evil.local",
            "-OutputPath C:\\temp\\x.json",
            "--help",
            "dc01; calc.exe",
            "dc01`whoami`",
            "dc01$(id)",
            '"dc01.corp.local"',
            "'dc01.corp.local'",
            "dc01 corp.local",
            "dc01\x00.corp.local",
            "dc01\nwhoami",
            "dc01&whoami",
            "dc01|dir",
            "dc01>out.txt",
            "dc01\\share",
            "dc01/path",
            "a" * 254,
        ],
    )
    def test_validate_live_target_rejects_injection(self, bad_target: str) -> None:
        with pytest.raises(ValidationError):
            validate_live_target(bad_target)


class TestAdgRunAudit:
    def test_rejects_zero_or_multiple_modes(self, tmp_path: Path) -> None:
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        with pytest.raises(ValidationError, match="exactly one"):
            service.run_audit()

        audit_file = _write_json(tmp_path / "audit.json", build_sample_audit_result())
        snap_file = _write_json(tmp_path / "snap.json", {"schema_type": "snapshot"})

        with pytest.raises(ValidationError, match="exactly one"):
            service.run_audit(audit_result_path=str(audit_file), snapshot_path=str(snap_file))

        with pytest.raises(ValidationError, match="exactly one"):
            service.run_audit(audit_result_path=str(audit_file), target="10.10.0.10")

    def test_loads_and_caches_valid_audit_result(self, tmp_path: Path) -> None:
        rem_dir = tmp_path / "remediation"
        rem_dir.mkdir()
        audit_file = _write_json(tmp_path / "audit_result.json", build_sample_audit_result())
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))

        summary = service.run_audit(audit_result_path=str(audit_file))

        assert summary["audit_id"] == AUDIT_ID
        assert summary["domain_dns_root"] == "corp.local"
        assert summary["domain_sid"] == DOMAIN_SID
        assert summary["risk_score"] == 68
        assert summary["risk_level"] == "high"
        assert summary["coverage_confidence"] == "partial"
        assert summary["remediation_dir_available"] is True
        assert summary["score_breakdown"]["rules_failed"] == 4

    def test_rejects_non_json_and_oversized_file(self, tmp_path: Path) -> None:
        bad_ext = tmp_path / "audit.txt"
        bad_ext.write_text("{}", encoding="utf-8")
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))

        with pytest.raises(ValidationError, match=r"\.json"):
            service.run_audit(audit_result_path=str(bad_ext))

        big_file = tmp_path / "big.json"
        with big_file.open("wb") as handle:
            handle.seek(MAX_JSON_FILE_BYTES)
            handle.write(b" ")

        with pytest.raises(ValidationError, match="size"):
            service.run_audit(audit_result_path=str(big_file))

    def test_rejects_invalid_schema_and_missing_rules(self, tmp_path: Path) -> None:
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))

        wrong_type = build_sample_audit_result()
        wrong_type["schema_type"] = "snapshot"
        p1 = _write_json(tmp_path / "wrong_type.json", wrong_type)
        with pytest.raises(ValidationError, match="schema_type"):
            service.run_audit(audit_result_path=str(p1))

        wrong_ver = build_sample_audit_result()
        wrong_ver["schema_version"] = "2.0.0"
        p2 = _write_json(tmp_path / "wrong_ver.json", wrong_ver)
        with pytest.raises(ValidationError, match="schema_version"):
            service.run_audit(audit_result_path=str(p2))

        missing_rule = build_sample_audit_result()
        missing_rule["findings"] = missing_rule["findings"][:-1]
        p3 = _write_json(tmp_path / "missing_rule.json", missing_rule)
        with pytest.raises(ValidationError, match="8 rules"):
            service.run_audit(audit_result_path=str(p3))

        assert len(RULE_IDS) == 8

    def test_snapshot_mode_invokes_engine_with_argv_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine_bin = tmp_path / "ad-guardian-engine.exe"
        engine_bin.write_bytes(b"fake")
        snap_file = _write_json(tmp_path / "snapshot.json", {"schema_type": "snapshot"})
        captured: list[tuple[list[str], dict[str, Any]]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured.append((cmd, kwargs))
            out_idx = cmd.index("--output") + 1
            rem_idx = cmd.index("--remediation-dir") + 1
            Path(cmd[rem_idx]).mkdir(parents=True, exist_ok=True)
            _write_json(Path(cmd[out_idx]), build_sample_audit_result())
            return subprocess.CompletedProcess(cmd, 0, stdout="[OK]", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        config = AdGuardianConfig(engine_bin=engine_bin, workdir=tmp_path / "work")
        service = AdGuardianService(config)

        summary = service.run_audit(
            snapshot_path=str(snap_file),
            language="en",
            timeout_seconds=45,
        )

        assert summary["audit_id"] == AUDIT_ID
        assert len(captured) == 1
        argv, kwargs = captured[0]
        assert argv[0] == str(engine_bin)
        assert "--input" in argv and str(snap_file) in argv
        assert "--output" in argv
        assert "--remediation-dir" in argv
        assert argv[argv.index("--language") + 1] == "en"
        assert kwargs.get("shell") is False
        assert kwargs.get("timeout") == 45

    def test_snapshot_mode_handles_engine_failure_and_timeout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine_bin = tmp_path / "ad-guardian-engine.exe"
        engine_bin.write_bytes(b"fake")
        snap_file = _write_json(tmp_path / "snapshot.json", {"schema_type": "snapshot"})
        config = AdGuardianConfig(engine_bin=engine_bin, workdir=tmp_path / "work")
        service = AdGuardianService(config)

        def fail_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="engine failed")

        monkeypatch.setattr(subprocess, "run", fail_run)
        with pytest.raises(AdGuardianError, match="engine"):
            service.run_audit(snapshot_path=str(snap_file))

        def timeout_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd, timeout=10)

        monkeypatch.setattr(subprocess, "run", timeout_run)
        with pytest.raises(AdGuardianError, match="timed out"):
            service.run_audit(snapshot_path=str(snap_file), timeout_seconds=10)

    def test_target_mode_invokes_collector_and_engine_without_shell(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine_bin = tmp_path / "ad-guardian-engine.exe"
        engine_bin.write_bytes(b"fake")
        collector = tmp_path / "Invoke-ADGuardianCollector.ps1"
        collector.write_text("# stub", encoding="utf-8")
        calls: list[tuple[list[str], dict[str, Any]]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append((cmd, kwargs))
            if "-File" in cmd:
                snap_out = Path(cmd[cmd.index("-OutputPath") + 1])
                _write_json(snap_out, {"schema_type": "snapshot"})
            else:
                audit_out = Path(cmd[cmd.index("--output") + 1])
                rem_out = Path(cmd[cmd.index("--remediation-dir") + 1])
                rem_out.mkdir(parents=True, exist_ok=True)
                _write_json(audit_out, build_sample_audit_result())
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        config = AdGuardianConfig(
            engine_bin=engine_bin,
            collector_script=collector,
            workdir=tmp_path / "work",
        )
        service = AdGuardianService(config)

        summary = service.run_audit(
            target="dc01.corp.local",
            query_all_dcs=True,
            timeout_seconds=30,
        )

        assert summary["audit_id"] == AUDIT_ID
        assert len(calls) == 2
        ps_argv, ps_kwargs = calls[0]
        assert ps_argv[0].lower().endswith(("powershell.exe", "pwsh.exe", "powershell", "pwsh"))
        assert "-NoProfile" in ps_argv
        assert "-NonInteractive" in ps_argv
        assert "-File" in ps_argv and str(collector) in ps_argv
        assert ps_argv[ps_argv.index("-Server") + 1] == "dc01.corp.local"
        assert "-QueryAllDcsForLastLogon" in ps_argv
        assert ps_argv[ps_argv.index("-TimeoutSeconds") + 1] == "30"
        assert ps_kwargs.get("shell") is False
        assert ps_kwargs.get("timeout") == 30

        eng_argv, eng_kwargs = calls[1]
        assert eng_argv[0] == str(engine_bin)
        assert eng_kwargs.get("shell") is False
        assert eng_kwargs.get("timeout") == 30


class TestAdgListAndGetFindings:
    def test_list_findings_filters_and_sorts(self, tmp_path: Path) -> None:
        audit_file = _write_json(tmp_path / "audit.json", build_sample_audit_result())
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        service.run_audit(audit_result_path=str(audit_file))

        default_fail = service.list_findings()
        assert [f["rule_id"] for f in default_fail["findings"]] == [
            "AD-001",
            "AD-004",
            "AD-008",
            "AD-007",
        ]
        assert "executive_summary" not in default_fail["findings"][0]

        all_items = service.list_findings(status="all")
        assert all_items["count"] == 8

        indeterminate = service.list_findings(status="indeterminate")
        assert [f["rule_id"] for f in indeterminate["findings"]] == ["AD-003"]

        high_only = service.list_findings(status="all", severity="high")
        assert [f["rule_id"] for f in high_only["findings"]] == ["AD-004", "AD-008"]

        single = service.list_findings(status="all", rule_id="AD-002")
        assert [f["rule_id"] for f in single["findings"]] == ["AD-002"]

    def test_get_finding_external_ref_object_filter_and_pagination(
        self, tmp_path: Path
    ) -> None:
        extras = [
            {
                "id": f"{DOMAIN_SID}-{2000 + i}",
                "display_name": f"svc_{i}",
                "distinguished_name": f"CN=svc_{i},DC=corp,DC=local",
                "object_type": "user",
                "risk_tag": "standard_rc4_only",
                "evidence": {"sam_account_name": f"svc_{i}"},
            }
            for i in range(5)
        ]
        audit_file = _write_json(
            tmp_path / "audit.json",
            build_sample_audit_result(extra_ad001_objects=extras),
        )
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        service.run_audit(audit_result_path=str(audit_file))

        page1 = service.get_finding("AD-001", offset=0, limit=3)
        assert page1["total_affected"] == 7
        assert page1["returned_count"] == 3
        assert page1["has_more"] is True
        assert page1["next_offset"] == 3
        assert (
            page1["affected_objects"][0]["external_ref"]
            == f"adg:{DOMAIN_SID}:AD-001:{DOMAIN_SID}-1101"
        )

        page3 = service.get_finding("AD-001", offset=6, limit=3)
        assert page3["returned_count"] == 1
        assert page3["has_more"] is False
        assert page3["next_offset"] is None

        filtered = service.get_finding("AD-001", object_id=f"{DOMAIN_SID}-1102")
        assert filtered["total_affected"] == 1
        assert filtered["affected_objects"][0]["display_name"] == "svc_web"

        domain_level = service.get_finding("AD-007")
        assert domain_level["rule_external_ref"] == f"adg:{DOMAIN_SID}:AD-007"
        assert domain_level["total_affected"] == 0

    def test_get_finding_rejects_invalid_pagination_and_enforces_byte_cap(
        self, tmp_path: Path
    ) -> None:
        huge_extras = [
            {
                "id": f"{DOMAIN_SID}-{3000 + i}",
                "display_name": f"svc_big_{i}",
                "distinguished_name": f"CN=svc_big_{i},DC=corp,DC=local",
                "object_type": "user",
                "risk_tag": "standard_rc4_only",
                "evidence": {
                    "blob_a": "A" * 3_500,
                    "blob_b": "B" * 3_500,
                    "blob_c": "C" * 3_500,
                },
            }
            for i in range(40)
        ]
        audit_file = _write_json(
            tmp_path / "audit.json",
            build_sample_audit_result(extra_ad001_objects=huge_extras),
        )
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        service.run_audit(audit_result_path=str(audit_file))

        with pytest.raises(ValidationError):
            service.get_finding("AD-001", offset=-1)
        with pytest.raises(ValidationError):
            service.get_finding("AD-001", limit=0)
        with pytest.raises(ValidationError):
            service.get_finding("AD-001", limit=101)

        res = service.get_finding("AD-001", offset=0, limit=50)
        encoded = json.dumps(res, ensure_ascii=False).encode("utf-8")
        assert len(encoded) <= MAX_GET_FINDING_BYTES
        assert res["truncated_for_size"] is True
        assert res["has_more"] is True


class TestAdGuardianMCPServerInProcess:
    def test_initialize_notifications_and_tools_list(self, tmp_path: Path) -> None:
        server = AdGuardianMCPServer(
            AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        )

        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp is not None
        assert init_resp["id"] == 1
        assert init_resp["result"]["protocolVersion"] == "2025-11-25"
        assert "tools" in init_resp["result"]["capabilities"]
        assert init_resp["result"]["serverInfo"]["name"] == "ad-guardian-mcp"

        assert (
            server.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
            is None
        )
        assert server.handle_request({"jsonrpc": "2.0", "method": "custom/notify"}) is None

        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        names = [t["name"] for t in list_resp["result"]["tools"]]
        assert names == [
            "adg_run_audit",
            "adg_list_findings",
            "adg_get_finding",
            "adg_suggest_remediation",
            "adg_attach_poc",
        ]

    def test_tools_call_dispatches_all_five_tools_end_to_end(
        self, tmp_path: Path
    ) -> None:
        rem_dir = tmp_path / "remediation"
        rem_dir.mkdir()
        rem_bytes = b"#Requires -Version 5.1\nWrite-Host 'Remediate'\n"
        rb_bytes = b"#Requires -Version 5.1\nWrite-Host 'Rollback'\n"
        (rem_dir / "remediate_AD-001.ps1").write_bytes(rem_bytes)
        (rem_dir / "rollback_AD-001.ps1").write_bytes(rb_bytes)
        rem_sha = hashlib.sha256(rem_bytes).hexdigest()
        rb_sha = hashlib.sha256(rb_bytes).hexdigest()
        manifest_bytes = (
            f"{rem_sha}  remediate_AD-001.ps1\n{rb_sha}  rollback_AD-001.ps1\n"
        ).encode("utf-8")
        (rem_dir / "manifest.sha256").write_bytes(manifest_bytes)

        audit = build_sample_audit_result()
        for f in audit["findings"]:
            if f["rule_id"] == "AD-001":
                f["remediation"]["script_sha256"] = rem_sha
                f["remediation"]["rollback_sha256"] = rb_sha
        audit["remediation_manifest"]["manifest_sha256"] = hashlib.sha256(
            manifest_bytes
        ).hexdigest()
        audit_path = _write_json(tmp_path / "audit_result.json", audit)

        server = AdGuardianMCPServer(
            AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        )
        set_facts_db_path(tmp_path / "rpc_facts.db")
        try:
            def call(req_id: int, tool: str, args: dict[str, Any]) -> dict[str, Any]:
                resp = server.handle_request(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": tool, "arguments": args},
                    }
                )
                assert resp is not None and "result" in resp
                return json.loads(resp["result"]["content"][0]["text"])

            run_out = call(1, "adg_run_audit", {"audit_result_path": str(audit_path)})
            assert run_out["audit_id"] == AUDIT_ID

            list_out = call(2, "adg_list_findings", {"status": "fail"})
            assert list_out["count"] == 4

            obj_id = f"{DOMAIN_SID}-1101"
            get_out = call(3, "adg_get_finding", {"rule_id": "AD-001", "object_id": obj_id})
            assert get_out["total_affected"] == 1

            rem_out = call(4, "adg_suggest_remediation", {"rule_id": "AD-001"})
            assert rem_out["execution_performed"] is False
            assert rem_out["requires_human_review"] is True
            assert rem_out["integrity_verified"] is True

            attach_out = call(
                5,
                "adg_attach_poc",
                {
                    "action": "attach",
                    "rule_id": "AD-001",
                    "object_id": obj_id,
                    "verified": True,
                    "evidence_cmd": "verify-spn",
                    "evidence_output": "SPN confirmed",
                },
            )
            assert attach_out["finding"]["verified"] is True

            get_poc_out = call(
                6,
                "adg_attach_poc",
                {"action": "get", "rule_id": "AD-001", "object_id": obj_id},
            )
            assert get_poc_out["count"] == 1
        finally:
            set_facts_db_path(None)

    def test_jsonrpc_error_paths_and_sanitized_internal_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        service = AdGuardianService(AdGuardianConfig(workdir=tmp_path / "work"))
        server = AdGuardianMCPServer(service)

        # Unknown method -> -32601
        r_method = server.handle_request({"jsonrpc": "2.0", "id": 10, "method": "nope"})
        assert r_method is not None and r_method["error"]["code"] == -32601

        # Missing / non-string tool name -> -32602
        for bad_params in ({}, {"name": ""}, {"name": 123}):
            r_name = server.handle_request(
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": bad_params}
            )
            assert r_name is not None and r_name["error"]["code"] == -32602

        # Non-dict arguments -> -32000
        r_args = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "adg_list_findings", "arguments": ["bad"]},
            }
        )
        assert r_args is not None and r_args["error"]["code"] == -32000
        assert "JSON object" in r_args["error"]["message"]

        # Unknown tool -> -32000
        r_unknown = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "adg_does_not_exist", "arguments": {}},
            }
        )
        assert r_unknown is not None and r_unknown["error"]["code"] == -32000
        assert "Unknown tool" in r_unknown["error"]["message"]

        # Missing required parameters -> -32000
        for tool_name, bad_args in (
            ("adg_get_finding", {}),
            ("adg_suggest_remediation", {}),
            ("adg_attach_poc", {"action": "get"}),
            ("adg_attach_poc", {"rule_id": "AD-001"}),
        ):
            r_req = server.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 14,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": bad_args},
                }
            )
            assert r_req is not None and r_req["error"]["code"] == -32000
            assert "Missing required" in r_req["error"]["message"]

        # Unexpected exception -> -32603 without leaking message or traceback
        def boom(**kwargs: Any) -> dict[str, Any]:
            raise RuntimeError("secret_internal_trace")

        monkeypatch.setattr(service, "list_findings", boom)
        r_int = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {"name": "adg_list_findings", "arguments": {}},
            }
        )
        assert r_int is not None and r_int["error"]["code"] == -32603
        assert r_int["error"]["message"] == "Internal ad-guardian MCP error"
        assert "secret_internal_trace" not in json.dumps(r_int)
        assert "Traceback" not in json.dumps(r_int)
        captured_err = capsys.readouterr().err
        assert "RuntimeError" in captured_err
        assert "secret_internal_trace" not in captured_err

    def test_main_loop_handles_blank_malformed_nondict_and_valid_requests(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_in = io.StringIO(
            "\n"
            "{bad json\n"
            "[1, 2]\n"
            '{"jsonrpc":"2.0","id":7,"method":"initialize"}\n'
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        )
        fake_out = io.StringIO()
        monkeypatch.setattr(sys, "stdin", fake_in)
        monkeypatch.setattr(sys, "stdout", fake_out)

        ad_guardian_mcp.main()

        lines = [line for line in fake_out.getvalue().splitlines() if line.strip()]
        assert len(lines) == 2
        err_resp = json.loads(lines[0])
        assert err_resp["error"]["code"] == -32700
        assert err_resp["error"]["message"] == "Parse error"
        ok_resp = json.loads(lines[1])
        assert ok_resp["id"] == 7
        assert ok_resp["result"]["serverInfo"]["name"] == "ad-guardian-mcp"
