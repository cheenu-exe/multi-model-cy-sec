import hashlib
import json
import sqlite3

import pytest

from app.config import ROLES, get_settings
from app.database import models
from app.database.database import MIGRATIONS, connect, init_db
from app.models.schemas import Record
from app.security import scope


def test_roles_and_independent_profiles(configure):
    assert ROLES == ("recon", "vapt", "pentest", "report")
    configure(MODEL_PROVIDER="offline", VAPT_PROVIDER="openrouter", VAPT_MODEL="openrouter/acme/vapt", VAPT_API_KEY="role-secret")
    profiles = get_settings().profiles
    assert profiles["vapt"].provider == "openrouter"
    assert profiles["vapt"].api_key == "role-secret"
    assert profiles["recon"].provider == "offline"
    assert "role-secret" not in str({k: v.model_dump() for k, v in profiles.items()})


def test_record_metadata_schema():
    record = Record.model_validate({
        "title": "Missing cookie flag", "evidence": "Set-Cookie: session=redacted",
        "severity": "medium", "cvss_score": 5.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "cwe": ["CWE-1004"], "cves": ["CVE-2024-12345"],
        "owasp": "A05:2021 Security Misconfiguration", "business_impact": "Session exposure",
        "false_positive_notes": "Only test environment observed",
    })
    assert record.cvss_score == 5.4
    assert record.cwe == ["CWE-1004"]
    assert record.cves == ["CVE-2024-12345"]
    with pytest.raises(Exception):
        Record.model_validate({"title": "bad", "evidence": "x", "cves": ["CVE-0000-1"]})


def test_target_allowlist_and_private_cidr(configure, monkeypatch):
    init_db()
    models.add_target("lab.example.test", cidr="192.168.56.0/24")
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("192.168.56.10", 0))])
    assert scope.authorize("lab.example.test") == "lab.example.test"
    assert scope.resolve_authorized("lab.example.test") == ["192.168.56.10"]
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 0))])
    with pytest.raises(scope.ScopeError):
        scope.resolve_authorized("lab.example.test")


def test_dns_rebinding_is_rejected(configure, monkeypatch):
    init_db()
    models.add_target("lab.example.test", cidr="192.168.56.0/24")
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("192.168.56.11", 0))])
    with pytest.raises(scope.ScopeError, match="DNS answer changed"):
        scope.verify_pinned_resolution("lab.example.test", ["192.168.56.10"])


def test_evidence_hash_and_immutability(client):
    from app.workers.job_worker import worker
    job = client.post("/api/v1/jobs", json={"target": "demo.invalid"}).json()
    worker.run_pending()
    evidence = client.get(f"/api/v1/jobs/{job['id']}/evidence").json()
    assert evidence and len(evidence[0]["sha256"]) == 64
    assert client.get(f"/api/v1/evidence/{evidence[0]['id']}/verify").json()["valid"]
    with pytest.raises(sqlite3.IntegrityError):
        with connect() as c:
            c.execute("UPDATE evidence SET content='{}' WHERE id=?", (evidence[0]["id"],))
    assert client.get(f"/api/v1/evidence/{evidence[0]['id']}/verify").json()["valid"]


def test_schema_upgrade_from_v1_preserves_records(configure):
    db_path = get_settings().db_path
    db_path.parent.mkdir(parents=True)
    with sqlite3.connect(db_path) as conn:
        conn.executescript((MIGRATIONS / "001_initial.sql").read_text() + "\nPRAGMA user_version=1;")
    job_id = models.insert_job("old.example.test", "assessment", {}, False)
    with connect() as conn:
        conn.execute("INSERT INTO reports VALUES('r',?,0,'{}','today')", (job_id,))
    assert init_db() == init_db() == 3
    assert models.get_job(job_id)["status"] == "failed"
    assert models.get_report("r")["job_id"] == job_id
    with connect() as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(evidence)")}
        assert "sha256" in cols
        assert conn.execute("SELECT count(*) FROM model_usage").fetchone()[0] == 0


def test_incompatible_database_refused(configure):
    path = get_settings().db_path
    path.parent.mkdir(parents=True)
    with sqlite3.connect(path) as conn:
        conn.executescript("CREATE TABLE jobs(id TEXT,result_json TEXT);PRAGMA user_version=1;")
    with pytest.raises(RuntimeError):
        init_db()
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1


def test_runner_uses_bounded_process(configure):
    from app.tools.runner import run_fixed
    result = run_fixed("python3", ["-c", "print('pars-runner-ok')"], timeout=5)
    assert result.available and result.exit_code == 0 and "pars-runner-ok" in result.stdout


def test_no_shell_in_target_parser():
    for value in ("a.com;id", "https://a.com", "*.a.com", "bad host", "localhost", "a.com/path"):
        with pytest.raises(scope.ScopeError):
            scope.target_entry(value)
    assert scope.target_entry("example.com") == "example.com"


def test_v2_evidence_hash_backfill(configure):
    """A v2 evidence row gets a verifiable digest without changing its content."""
    path = get_settings().db_path
    path.parent.mkdir(parents=True)
    with sqlite3.connect(path) as conn:
        conn.executescript(
            (MIGRATIONS / "001_initial.sql").read_text()
            + "\n"
            + (MIGRATIONS / "002_reviews.sql").read_text()
            + "\nPRAGMA user_version=2;"
        )
    job_id = models.insert_job("legacy.example.test", "assessment", {}, False)
    with connect() as conn:
        conn.execute("UPDATE jobs SET status='completed' WHERE id=?", (job_id,))
        legacy = {
            "id": "legacy-evidence-id", "job_id": job_id, "tool": "legacy-tool",
            "summary": "Evidence imported from v2", "data": json.dumps({"result": "retained"}),
            "timestamp": "2026-12-24T00:00:00+00:00", "target": "legacy.example.test",
        }
        content = models.canonical_json(legacy)
        conn.execute("INSERT INTO evidence(id,job_id,content) VALUES(?,?,?)", (legacy["id"], job_id, content))
    assert init_db() == 3
    expected = hashlib.sha256(content.encode()).hexdigest()
    row = models.get_evidence("legacy-evidence-id")
    assert row["sha256"] == expected
    assert row["data"] == json.dumps({"result": "retained"})
    assert models.verify_evidence("legacy-evidence-id")["valid"] is True


def test_evidence_redacts_secrets_before_hashing(configure):
    init_db()
    job_id = models.insert_job("demo.invalid", "assessment", {}, True)
    item = {
        "id": models.new_id(), "job_id": job_id, "source_agent": "operator", "tool": "test",
        "evidence_type": "operator_record", "timestamp": models.now(), "target": "demo.invalid",
        "output_reference": "manual", "summary": "redaction check",
        "data": '{"authorization":"Bearer super-secret-value","access_token":"token-value","note":"Set-Cookie: session=abc123; HttpOnly; Secure"}',
        "sha256": "", "validation_status": "unreviewed", "demo": True,
    }
    saved = models.add_evidence(item)
    assert "super-secret-value" not in saved["data"]
    assert "token-value" not in saved["data"]
    assert "abc123" not in saved["data"]
    assert models.verify_evidence(item["id"])["valid"] is True


def test_loopback_and_reserved_addresses_never_become_allowed_by_cidr(configure, monkeypatch):
    init_db()
    models.add_target("127.0.0.1", cidr="127.0.0.1/32")
    with pytest.raises(scope.ScopeError, match="Loopback"):
        scope.resolve_authorized("127.0.0.1")
    models.add_target("192.0.2.10", cidr="192.0.2.10/32")
    with pytest.raises(scope.ScopeError, match="special-use"):
        scope.resolve_authorized("192.0.2.10")


def test_agent_context_is_role_scoped():
    from app.agents.base import _context_payload
    from app.models.schemas import Asset, Evidence, Finding, ReviewData

    evidence = [
        Evidence(id="r", job_id="j", source_agent="recon", tool="nmap", evidence_type="port_scan", timestamp="t", target="lab.example.test", output_reference="r", summary="recon", data="{}", sha256="a"),
        Evidence(id="v", job_id="j", source_agent="vapt", tool="nikto", evidence_type="vulnerability_scan", timestamp="t", target="lab.example.test", output_reference="v", summary="vapt", data="{}", sha256="b"),
        Evidence(id="p", job_id="j", source_agent="pentest", tool="http-probe", evidence_type="validation", timestamp="t", target="lab.example.test", output_reference="p", summary="pentest", data="{}", sha256="c"),
    ]
    finding = Finding(id="f", job_id="j", title="Candidate", asset="lab.example.test", severity="info", status="potential", evidence_ids=["r", "p"])
    data = ReviewData(assets=[Asset(type="hostname", value="lab.example.test")], evidence=evidence, findings=[finding])
    assert [e["id"] for e in _context_payload(data, "recon")["evidence"]] == ["r"]
    assert [e["id"] for e in _context_payload(data, "vapt")["evidence"]] == ["r", "v"]
    assert [e["id"] for e in _context_payload(data, "pentest")["evidence"]] == ["r", "p"]
    assert [e["id"] for e in _context_payload(data, "report")["evidence"]] == ["r", "v", "p"]


def test_runner_terminates_process_on_cancellation(configure):
    from app.tools.runner import run_fixed
    checks = {"count": 0}

    def cancel():
        checks["count"] += 1
        return checks["count"] >= 2

    result = run_fixed("python3", ["-c", "import time; print('started', flush=True); time.sleep(30)"], timeout=10, cancel_check=cancel)
    assert result.cancelled is True
    assert result.timed_out is False
    assert result.exit_code is not None


def test_cidr_is_bound_to_the_specific_registered_target(configure, monkeypatch):
    init_db()
    models.add_target("lab-one.example.test", cidr="192.168.56.0/24")
    models.add_target("lab-two.example.test", cidr="10.44.0.0/16")

    # A target cannot borrow another hostname's CIDR permission.
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.44.1.20", 0))])
    with pytest.raises(scope.ScopeError, match="outside this target's"):
        scope.resolve_authorized("lab-one.example.test")

    # A configured CIDR also restricts public DNS answers to the registered range.
    monkeypatch.setattr(scope.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("8.8.8.8", 0))])
    with pytest.raises(scope.ScopeError, match="outside this target's"):
        scope.resolve_authorized("lab-one.example.test")


def test_nmap_xml_parser_and_vapt_evidence_correlation():
    from app.tools.recon import _nmap_services
    from app.tools.vapt import analyze

    xml = '''<nmaprun><host><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.2"/></port><port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port></ports></host></nmaprun>'''
    services = _nmap_services(xml)
    assert services == [{"protocol": "tcp", "port": 80, "service": "http", "product": "nginx", "version": "1.2"}]

    job = {"id": "job-1", "target": "lab.example.test", "demo": False}
    findings = analyze(job, [
        {"id": "ev-header", "tool": "http-probe", "evidence_type": "http_headers", "data": json.dumps({"ok": True, "headers": {"server": "nginx/1.2", "set-cookie": "session=redacted"}})},
        {"id": "ev-ffuf", "tool": "ffuf", "evidence_type": "content_discovery", "data": json.dumps({"output": json.dumps({"results": [{"input": {"FUZZ": ".env"}, "status": 200}]})})},
    ])
    assert len(findings) == 4
    assert all(f.status == "potential" for f in findings)
    assert all("ev-header" in f.evidence_ids or "ev-ffuf" in f.evidence_ids for f in findings)
    assert all(not f.cves and f.cvss_score is None for f in findings)


def test_pentest_validation_repeats_headers_without_network(configure, monkeypatch):
    from app.tools import pentest

    init_db()
    job_id = models.insert_job("demo.invalid", "assessment", {}, True)
    finding = {
        "id": "finding-1", "job_id": job_id, "title": "Recommended HTTP security headers are missing",
        "description": "The observed HTTP response did not include: content-security-policy. This is a hardening observation.",
        "asset": "demo.invalid", "severity": "info", "status": "potential", "confidence": "high",
        "evidence_ids": ["header-1"], "fingerprint": "fp", "demo": True,
    }
    header = {"id": "header-1", "job_id": job_id, "source_agent": "recon", "tool": "http-probe", "evidence_type": "http_headers", "timestamp": models.now(), "target": "demo.invalid", "output_reference": "header-1", "summary": "HTTP headers", "data": json.dumps({"address": "192.0.2.10", "headers": {}}), "sha256": "", "validation_status": "unreviewed", "demo": True}
    monkeypatch.setattr(pentest, "verify_pinned_resolution", lambda host, ips, demo=False: ips)
    monkeypatch.setattr(pentest, "get_headers", lambda ip, host: {"ok": True, "status": 200, "headers": {}, "redirect_not_followed": False})
    updated, evidence = pentest.validate({"id": job_id, "target": "demo.invalid", "demo": True}, ["192.0.2.10"], [finding], [header])
    assert updated[0]["status"] == "validated"
    assert evidence[0]["source_agent"] == "pentest"
    assert evidence[0]["sha256"]
    assert evidence[0]["id"] in updated[0]["evidence_ids"]


def test_http_url_brackets_ipv6_literals():
    from app.tools.http_probe import http_url

    assert http_url("192.168.56.10") == "http://192.168.56.10/"
    assert http_url("2001:db8::10", "/FUZZ") == "http://[2001:db8::10]/FUZZ"


def test_cookie_redaction_preserves_security_attribute_metadata(configure):
    from app.security.redaction import sanitize_evidence_data

    safe = json.loads(sanitize_evidence_data(json.dumps({
        "headers": {"set-cookie": "session=secret-value; Path=/; HttpOnly; Secure; SameSite=Lax"}
    })))
    cookie = safe["headers"]["set-cookie"]
    assert "secret-value" not in cookie
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Lax" in cookie


def test_v2_snapshot_roles_and_schema_are_normalized():
    from app.orchestrator.workflow import _as_data

    legacy = {
        "assets": [{"type": "case", "value": "app.example.test"}],
        "evidence": [{
            "id": "old-evidence", "job_id": "old-job", "source_agent": "inventory",
            "tool": "submission", "timestamp": "2026-01-01T00:00:00+00:00",
            "target": "app.example.test", "output_reference": "ref-1", "summary": "Legacy evidence",
            "data": "observed", "demo": False,
        }],
        "findings": [{
            "id": "old-finding", "job_id": "old-job", "title": "Legacy finding",
            "description": "", "asset": "app.example.test", "severity": "low",
            "status": "potential", "confidence": "medium", "evidence_ids": ["old-evidence"],
            "impact": "", "remediation": "", "fingerprint": "fp", "demo": False,
            "legacy_unknown": "discard only because it is not a supported finding field",
        }],
        "stages": [{
            "agent": "inventory", "model": "demo/inventory", "provider": "demo",
            "output": {"summary": "done", "inventory_notes": "observed"},
            "evidence_ids": ["old-evidence"], "status": "completed", "errors": [], "demo": False,
        }],
    }
    data = _as_data(legacy)
    assert data.evidence[0].source_agent == "recon"
    assert data.evidence[0].evidence_type == "legacy" and data.evidence[0].sha256 == ""
    assert data.findings[0].evidence_ids == ["old-evidence"]
    assert data.stages[0].agent == "recon"
