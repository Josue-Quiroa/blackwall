"""Tests for pentestagent.store.sqlite_store (Cycle 1: core store)."""

from __future__ import annotations

import logging
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from pentestagent.store import (
    SCHEMA_VERSION,
    FactStore,
    get_facts_db_path,
    sanitize_secret_ref,
    set_facts_db_path,
)


@pytest.fixture
def store(tmp_path: Path) -> FactStore:
    db_path = tmp_path / "facts.db"
    return FactStore(db_path)


class TestSchemaAndPragmas:
    def test_schema_tables_and_version_created(self, store: FactStore):
        assert store.get_schema_version() == SCHEMA_VERSION == "1"

        conn = sqlite3.connect(str(store.db_path))
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            meta_row = conn.execute(
                "SELECT value FROM schema_meta WHERE key='schema_version'"
            ).fetchone()
        finally:
            conn.close()

        assert {"schema_meta", "hosts", "services", "credentials", "findings"} <= tables
        assert meta_row is not None
        assert meta_row[0] == "1"

    def test_pragmas_wal_busy_timeout_foreign_keys(self, store: FactStore):
        pragmas = store.get_pragmas()
        assert str(pragmas["journal_mode"]).lower() == "wal"
        assert int(pragmas["busy_timeout"]) == 5000
        assert int(pragmas["foreign_keys"]) == 1

    def test_empty_store_has_no_facts_and_zero_summary(self, store: FactStore):
        assert store.has_facts() is False
        assert store.get_summary() == {
            "hosts": 0,
            "services": 0,
            "credentials": 0,
            "findings_total": 0,
            "findings_verified": 0,
            "findings_unverified": 0,
        }


class TestHostsAndServices:
    def test_upsert_host_normalizes_and_preserves_fields(self, store: FactStore):
        first = store.upsert_host("  10.10.10.5  ", os="Linux 5.15", scope_tag="internal")
        assert first.ip_or_host == "10.10.10.5"
        assert first.os == "Linux 5.15"
        assert first.scope_tag == "internal"
        assert first.discovered_at

        # Re-upsert with None fields must preserve existing non-null values and row id
        second = store.upsert_host("10.10.10.5", os=None, scope_tag=None)
        assert second.id == first.id
        assert second.os == "Linux 5.15"
        assert second.scope_tag == "internal"
        assert second.discovered_at == first.discovered_at

        # Re-upsert with updated hostname casing must not duplicate
        third = store.upsert_host("DC01.CORP.LOCAL", os="Windows Server 2022")
        fourth = store.upsert_host("dc01.corp.local", scope_tag="ad")
        assert fourth.id == third.id
        assert fourth.os == "Windows Server 2022"
        assert fourth.scope_tag == "ad"
        assert len(store.query_hosts()) == 2

    def test_upsert_host_rejects_empty(self, store: FactStore):
        with pytest.raises(ValueError, match="ip_or_host"):
            store.upsert_host("   ")

    def test_upsert_service_creates_host_and_deduplicates(self, store: FactStore):
        svc1 = store.upsert_service(
            "10.10.10.10",
            443,
            proto="TCP",
            service="https",
            version="nginx 1.24",
            banner="Server: nginx",
        )
        assert svc1.port == 443
        assert svc1.proto == "tcp"
        assert svc1.host == "10.10.10.10"

        svc2 = store.upsert_service(
            "10.10.10.10",
            443,
            proto="tcp",
            version=None,
            banner="X" * 3000,
        )
        assert svc2.id == svc1.id
        assert svc2.service == "https"
        assert svc2.version == "nginx 1.24"
        assert svc2.banner is not None and len(svc2.banner) == 2000

        assert len(store.query_hosts()) == 1
        assert len(store.query_services(host="10.10.10.10", port=443)) == 1
        assert store.query_services(host="10.10.10.99") == []

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, True])
    def test_upsert_service_rejects_invalid_port(self, store: FactStore, bad_port):
        with pytest.raises(ValueError, match="port"):
            store.upsert_service("10.0.0.1", bad_port)  # type: ignore[arg-type]

    def test_upsert_service_rejects_invalid_proto(self, store: FactStore):
        with pytest.raises(ValueError, match="proto"):
            store.upsert_service("10.0.0.1", 80, proto="icmp")

    def test_services_foreign_key_cascade_delete(self, store: FactStore):
        svc = store.upsert_service("10.10.10.20", 22, service="ssh")
        conn = sqlite3.connect(str(store.db_path))
        try:
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("DELETE FROM hosts WHERE id = ?", (svc.host_id,))
            conn.commit()
            remaining = conn.execute("SELECT COUNT(*) FROM services").fetchone()[0]
        finally:
            conn.close()
        assert remaining == 0


class TestCredentialsAndRedaction:
    @pytest.mark.parametrize(
        "safe_ref",
        [
            "ref:cred-1",
            "vault:ad/svc_sql",
            "loot:creds/admin.ccache",
            "file:keys/id.ref",
            "env:SVC_PASS",
        ],
    )
    def test_safe_references_preserved(self, store: FactStore, safe_ref: str):
        sanitized, redacted = sanitize_secret_ref(safe_ref, "password")
        assert sanitized == safe_ref
        assert redacted is False

        cred = store.upsert_credential("svc_sql", "password", safe_ref, source="smb")
        assert cred.secret_ref_or_redacted == safe_ref

    @pytest.mark.parametrize(
        "token",
        ["[REDACTED]", "REDACTED", "<redacted>", "***", "[REDACTED:ntlm]"],
    )
    def test_explicit_redaction_tokens_accepted(self, token: str):
        sanitized, redacted = sanitize_secret_ref(token, "ntlm")
        assert sanitized.startswith("[REDACTED:")
        assert redacted is False

    @pytest.mark.parametrize(
        "secret_type,raw_secret",
        [
            ("password", "Summer2026!"),
            (
                "ntlm",
                "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
            ),
            (
                "token",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig",
            ),
            ("key", "-----BEGIN OPENSSH PRIVATE KEY-----AAAA"),
            ("token", "sk-proj-1234567890abcdef12345678"),
            ("password", "ref:../../etc/shadow"),
            (
                "ntlm",
                "ref:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
            ),
        ],
    )
    def test_raw_secrets_auto_redacted_and_never_stored_or_logged(
        self,
        store: FactStore,
        caplog: pytest.LogCaptureFixture,
        secret_type: str,
        raw_secret: str,
    ):
        with caplog.at_level(logging.DEBUG):
            cred = store.upsert_credential(
                "administrator", secret_type, raw_secret, source="dc01"
            )

        assert cred.secret_ref_or_redacted == f"[REDACTED:{secret_type}]"
        assert raw_secret not in cred.secret_ref_or_redacted
        assert raw_secret not in caplog.text

        raw_bytes = store.db_path.read_bytes()
        assert raw_secret.encode("utf-8") not in raw_bytes
        for sidecar in (
            Path(f"{store.db_path}-wal"),
            Path(f"{store.db_path}-shm"),
        ):
            if sidecar.exists():
                assert raw_secret.encode("utf-8") not in sidecar.read_bytes()

    def test_credential_upsert_updates_valid_without_duplicating(self, store: FactStore):
        c1 = store.upsert_credential("bob", "password", "ref:bob-1", source="ldap", valid=None)
        c2 = store.upsert_credential("bob", "password", "ref:bob-1", source="ldap", valid=True)
        c3 = store.upsert_credential("bob", "password", "ref:bob-1", source="ldap", valid=False)
        assert c1.id == c2.id == c3.id
        assert c1.valid is None
        assert c2.valid is True
        assert c3.valid is False
        assert len(store.query_credentials(username="bob")) == 1
        assert len(store.query_credentials(valid=False)) == 1
        assert len(store.query_credentials(valid=True)) == 0

    def test_invalid_secret_type_and_valid_never_echo_raw_secret(
        self, store: FactStore, caplog: pytest.LogCaptureFixture
    ):
        raw_secret = "UltraSecretValue!999"
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(ValueError) as exc1:
                store.upsert_credential("admin", "plaintext", raw_secret)
            with pytest.raises(ValueError) as exc2:
                store.upsert_credential("admin", "password", raw_secret, valid="yes")  # type: ignore[arg-type]

        assert raw_secret not in str(exc1.value)
        assert raw_secret not in str(exc2.value)
        assert raw_secret not in caplog.text


class TestFindingsAndFiltering:
    def test_finding_defaults_unverified_and_requires_evidence_to_verify(
        self, store: FactStore
    ):
        hyp = store.upsert_finding(
            "Possible SQLi on /search",
            "medium",
            "10.10.10.5",
        )
        assert hyp.verified is False
        assert hyp.status == "open"
        assert hyp.external_ref is None

        with pytest.raises(ValueError, match="evidence"):
            store.upsert_finding(
                "Claimed RCE without proof",
                "critical",
                "10.10.10.5",
                verified=True,
            )

    def test_finding_verified_with_evidence_and_preserves_evidence_on_update(
        self, store: FactStore
    ):
        f1 = store.upsert_finding(
            "SMB Signing Disabled",
            "medium",
            "10.10.10.5",
            verified=True,
            evidence_cmd="nmap --script smb2-security-mode -p445 10.10.10.5",
            evidence_output="Message signing enabled but not required",
            source_tool="nmap",
        )
        assert f1.verified is True

        # Updating status while keeping verified=True preserves existing evidence
        f2 = store.upsert_finding(
            "smb signing disabled",
            "high",
            "10.10.10.5",
            status="confirmed",
            verified=True,
        )
        assert f2.id == f1.id
        assert f2.severity == "high"
        assert f2.status == "confirmed"
        assert f2.evidence_cmd == f1.evidence_cmd
        assert f2.evidence_output == f1.evidence_output

    def test_finding_deduplicates_by_external_ref_and_truncates_output(
        self, store: FactStore
    ):
        f1 = store.upsert_finding(
            "Kerberoastable Account",
            "high",
            "dc01.corp.local",
            external_ref="ADG-2026-001",
            verified=True,
            evidence_output="A" * 10000,
        )
        assert f1.evidence_output is not None and len(f1.evidence_output) == 8000

        f2 = store.upsert_finding(
            "Kerberoastable SPN (Updated Title)",
            "critical",
            "dc01.corp.local",
            external_ref="ADG-2026-001",
            verified=True,
            evidence_cmd="GetUserSPNs.py corp.local/user",
        )
        assert f2.id == f1.id
        assert f2.severity == "critical"
        assert f2.title == "Kerberoastable SPN (Updated Title)"
        assert len(store.query_findings(external_ref="ADG-2026-001")) == 1

    def test_query_findings_filters_and_orders_by_severity(self, store: FactStore):
        store.upsert_finding("Low info", "low", "10.0.0.1", status="open")
        store.upsert_finding(
            "Crit bug",
            "critical",
            "10.0.0.1",
            verified=True,
            evidence_cmd="curl -I http://10.0.0.1",
            status="confirmed",
            source_tool="curl",
        )
        store.upsert_finding("High hyp", "high", "10.0.0.2", status="potential")
        store.upsert_finding("Med bug", "medium", "10.0.0.1", status="open")

        all_rows = store.query_findings()
        assert [r.severity for r in all_rows] == ["critical", "high", "medium", "low"]

        assert len(store.query_findings(target="10.0.0.1")) == 3
        assert len(store.query_findings(host="10.0.0.1", verified=True)) == 1
        assert len(store.query_findings(verified=False)) == 3
        assert len(store.query_findings(severity="high")) == 1
        assert len(store.query_findings(status="confirmed")) == 1
        assert len(store.query_findings(source_tool="curl")) == 1
        assert len(store.query_findings(limit=2)) == 2

        summary = store.get_summary()
        assert summary["findings_total"] == 4
        assert summary["findings_verified"] == 1
        assert summary["findings_unverified"] == 3
        assert store.has_facts() is True


class TestSecurityAndWindowsConcurrency:
    def test_sql_injection_payloads_treated_as_literals(self, store: FactStore):
        sqli_host = "10.0.0.1'; DROP TABLE hosts; --"
        sqli_user = "admin' OR 1=1 --"
        sqli_title = "XSS'; DELETE FROM findings; --"
        sqli_ref = "ADG-1' OR '1'='1"

        store.upsert_host(sqli_host)
        store.upsert_credential(sqli_user, "password", "ref:sqli", source=sqli_host)
        store.upsert_finding(sqli_title, "low", sqli_host, external_ref=sqli_ref)

        assert len(store.query_hosts(host=sqli_host)) == 1
        assert len(store.query_credentials(username=sqli_user)) == 1
        assert len(store.query_findings(external_ref=sqli_ref)) == 1
        assert store.query_findings(target="' OR 1=1 --") == []

    def test_windows_file_handles_closed_allows_immediate_unlink(self, tmp_path: Path):
        db_path = tmp_path / "ephemeral.db"
        store = FactStore(db_path)
        store.upsert_host("10.0.0.5", os="Linux")
        store.upsert_service("10.0.0.5", 80, service="http")
        _ = store.query_hosts()
        _ = store.query_services()

        for candidate in (
            db_path,
            Path(f"{db_path}-wal"),
            Path(f"{db_path}-shm"),
        ):
            if candidate.exists():
                candidate.unlink()
        assert not db_path.exists()

    def test_multithreaded_concurrent_writes_succeed_without_loss(self, store: FactStore):
        def _worker(idx: int) -> None:
            host = f"10.20.0.{idx}"
            store.upsert_host(host, os="Linux")
            store.upsert_service(host, 8000 + idx, service="http")
            store.upsert_finding(
                f"Finding {idx}",
                "medium",
                host,
                external_ref=f"EXT-{idx}",
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_worker, range(1, 25)))

        summary = store.get_summary()
        assert summary["hosts"] == 24
        assert summary["services"] == 24
        assert summary["findings_total"] == 24


class TestPathResolution:
    def test_path_precedence_custom_over_env_over_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        custom_path = tmp_path / "custom.db"
        env_path = tmp_path / "env.db"
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PENTESTAGENT_FACTS_DB", str(env_path))

        try:
            set_facts_db_path(None)
            assert get_facts_db_path() == env_path

            set_facts_db_path(custom_path)
            assert get_facts_db_path() == custom_path

            set_facts_db_path(None)
            monkeypatch.delenv("PENTESTAGENT_FACTS_DB", raising=False)
            assert get_facts_db_path().name == "facts.db"
        finally:
            set_facts_db_path(None)
