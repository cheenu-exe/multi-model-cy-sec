from app.database import models
from app.workers.job_worker import worker

ROOT = "/api/v1"


def demo_job(client, options=None):
    response = client.post(ROOT + "/jobs", json={"target": "demo.invalid", "options": options or {}})
    assert response.status_code == 202, response.text
    return response.json()


def test_health_auth_and_error_envelope(client):
    assert client.get("/health", headers={"X-API-Key": ""}).json()["status"] == "ok"
    for headers in ({"X-API-Key": ""}, {"X-API-Key": "wrong"}):
        response = client.get(ROOT + "/jobs", headers=headers)
        assert response.status_code == 401
        assert response.json()["error"]["code"] == 401
    bearer = {"X-API-Key": "", "Authorization": f"Bearer {client.headers['X-API-Key']}"}
    assert client.get(ROOT + "/jobs", headers=bearer).status_code == 200


def test_agents_registered(client):
    names = [a["name"] for a in client.get(ROOT + "/agents").json()]
    assert names == ["recon", "vapt", "pentest", "report"]
    assert client.get(ROOT + "/agents/recon").json()["role"] == "Recon Agent"
    assert client.get(ROOT + "/agents/nope").status_code == 404


def test_demo_assessment_and_reports(client):
    job = demo_job(client)
    duplicate = client.post(ROOT + "/jobs", json={"target": "demo.invalid"})
    assert duplicate.status_code == 409
    worker.run_pending()
    result = client.get(f"{ROOT}/jobs/{job['id']}").json()
    assert result["status"] == "completed", result
    assert [s["agent"] for s in result["result"]["stages"]] == ["recon", "vapt", "report"]
    assert "context" not in result["result"]

    evidence = client.get(f"{ROOT}/jobs/{job['id']}/evidence").json()
    assert len(evidence) == 1 and evidence[0]["sha256"]
    assert client.get(f"{ROOT}/evidence/{evidence[0]['id']}/verify").json()["valid"] is True
    assert client.get(f"{ROOT}/evidence/{evidence[0]['id']}").json()["sha256"] == evidence[0]["sha256"]
    assert client.get(ROOT + "/findings").json() == []

    report_id = client.get(ROOT + "/reports").json()[0]["id"]
    assert client.get(f"{ROOT}/reports/{report_id}").json()["content"]["demo"] is True
    for fmt, prefix in (("json", b"{"), ("md", b"# "), ("html", b"<!DOCTYPE"), ("pdf", b"%PDF")):
        response = client.get(f"{ROOT}/reports/{report_id}/download?format={fmt}")
        assert response.status_code == 200 and response.content.startswith(prefix), fmt


def test_single_agent_runs_with_source_context(client):
    first = client.post(ROOT + "/agents/recon/run", json={"target": "demo.invalid"})
    assert first.status_code == 202, first.text
    worker.run_pending()
    assert client.get(f"{ROOT}/jobs/{first.json()['id']}").json()["status"] == "completed"

    second = client.post(ROOT + "/agents/report/run", json={"source_job_id": first.json()["id"]})
    assert second.status_code == 202, second.text
    worker.run_pending()
    assert client.get(f"{ROOT}/jobs/{second.json()['id']}").json()["status"] == "completed"
    assert client.post(ROOT + "/agents/report/run", json={}).status_code == 400


def test_derived_agent_run_copies_source_records_and_reexecutes_role(client):
    record = {
        "title": "Inherited operator finding",
        "evidence": "Evidence supplied in the source assessment.",
        "severity": "low",
        "status": "potential",
        "confidence": "medium",
    }
    source = demo_job(client, {"records": [record]})
    worker.run_pending()
    source_finding = client.get(ROOT + "/findings", params={"job_id": source["id"]}).json()[0]
    source_evidence = client.get(f"{ROOT}/jobs/{source['id']}/evidence").json()

    derived = client.post(ROOT + "/agents/vapt/run", json={"source_job_id": source["id"]})
    assert derived.status_code == 202, derived.text
    worker.run_pending()
    derived_job = client.get(f"{ROOT}/jobs/{derived.json()['id']}").json()
    assert derived_job["status"] == "completed"
    assert client.get(f"{ROOT}/jobs/{derived.json()['id']}/stages").json()[0]["agent"] == "vapt"

    copied_findings = client.get(ROOT + "/findings", params={"job_id": derived.json()["id"]}).json()
    copied_evidence = client.get(f"{ROOT}/jobs/{derived.json()['id']}/evidence").json()
    assert len(copied_findings) == 1 and copied_findings[0]["id"] != source_finding["id"]
    assert copied_findings[0]["job_id"] == derived.json()["id"]
    assert copied_evidence and all(item["job_id"] == derived.json()["id"] for item in copied_evidence)
    assert all(item["sha256"] for item in copied_evidence)

    # The derived job did not modify or replace the original source records.
    retained_source = client.get(ROOT + "/findings", params={"job_id": source["id"]}).json()
    assert retained_source[0]["id"] == source_finding["id"]
    assert retained_source[0]["status"] == source_finding["status"]
    assert client.get(f"{ROOT}/jobs/{source['id']}/evidence").json() == source_evidence


def test_active_scan_requires_config_and_operator_approval(client, configure, monkeypatch):
    from app.security import scope
    from app.tools import recon as recon_tools, vapt as vapt_tools, pentest as pentest_tools

    models.add_target("lab.example.test", cidr="192.168.56.0/24", note="isolated lab")
    denied = client.post(ROOT + "/jobs", json={"target": "lab.example.test", "options": {"active_scan": True}})
    assert denied.status_code == 403

    configure(MODEL_PROVIDER="offline", ACTIVE_SCANNING_ENABLED="true")
    monkeypatch.setattr(scope, "resolve_authorized", lambda host, demo=False: ["192.168.56.10"])
    monkeypatch.setattr(scope, "verify_pinned_resolution", lambda host, pinned, demo=False: pinned)
    monkeypatch.setattr(recon_tools, "collect", lambda host, pinned, active, demo=False, cancel_check=None: (
        [
            {"source_agent": "recon", "tool": "system-resolver", "evidence_type": "dns", "summary": "DNS", "data": '{"host":"lab.example.test","addresses":["192.168.56.10"]}'},
            {"source_agent": "recon", "tool": "nmap", "evidence_type": "port_scan", "summary": "port scan", "data": '{"services":[{"address":"192.168.56.10","port":80,"protocol":"tcp","service":"http","product":"","version":""}]}'},
        ],
        [{"type": "hostname", "value": host, "details": {"resolved_ips": pinned}}],
    ))
    monkeypatch.setattr(vapt_tools, "collect", lambda job, pinned, evidence, cancel_check=None: evidence)
    monkeypatch.setattr(pentest_tools, "validate", lambda job, pinned, findings, evidence, cancel_check=None: (findings, []))

    created = client.post(ROOT + "/jobs", json={"target": "lab.example.test", "options": {"active_scan": True}})
    assert created.status_code == 202, created.text
    jid = created.json()["id"]
    worker.run_pending()
    waiting = client.get(f"{ROOT}/jobs/{jid}").json()
    assert waiting["status"] == "awaiting_approval" and waiting["stage"] == "pentest"
    assert client.post(f"{ROOT}/jobs/{jid}/approve").status_code == 200
    assert client.post(f"{ROOT}/jobs/{jid}/approve").status_code == 409
    worker.run_pending()
    completed = client.get(f"{ROOT}/jobs/{jid}").json()
    assert completed["status"] == "completed", completed
    assert [s["agent"] for s in completed["result"]["stages"]] == ["recon", "vapt", "pentest", "report"]


def test_cancel_and_system_status(client):
    job = demo_job(client)
    cancelled = client.post(f"{ROOT}/jobs/{job['id']}/cancel")
    assert cancelled.status_code == 200 and cancelled.json()["status"] == "cancelled"
    assert client.post(f"{ROOT}/jobs/{job['id']}/cancel").status_code == 409
    worker.run_pending()
    assert client.get(f"{ROOT}/jobs/{job['id']}").json()["status"] == "cancelled"
    assert client.get(ROOT + "/system/status").json()["demo"] is True
    assert client.get(ROOT + "/system/resources").json()["memory"]["total_mb"] > 0
    assert client.get(ROOT + "/model/status").json()["healthy"] is True
    assert client.post(ROOT + "/model/test").json()["ok"] is True


def test_validation_errors_and_body_limit(client):
    for body in (
        {"target": ""},
        {"target": "demo.invalid", "options": {"shell": "id"}},
        {"target": "demo.invalid", "options": {"active_scan": True, "require_approval": False}},
    ):
        assert client.post(ROOT + "/jobs", json=body).status_code in (400, 403, 422)
    assert client.post(ROOT + "/jobs", content="x" * 70_000).status_code == 413


def test_finding_metadata_survives_database_and_all_report_formats(client):
    record = {
        "title": "Manual finding with full metadata",
        "evidence": "Observed in an authorized lab; all values are synthetic.",
        "severity": "medium",
        "status": "potential",
        "confidence": "high",
        "description": "A detailed technical description.",
        "impact": "Technical impact field remains distinct.",
        "business_impact": "Business impact field remains distinct.",
        "remediation": "Apply the documented remediation.",
        "cvss_score": 5.4,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "cwe": ["CWE-1004"],
        "cves": ["CVE-2024-12345"],
        "owasp": "A05:2021 Security Misconfiguration",
        "false_positive_notes": "Recheck against production configuration.",
        "reference": "operator-ticket-17",
    }
    job = demo_job(client, {"records": [record]})
    worker.run_pending()
    stored = client.get(ROOT + "/findings", params={"job_id": job["id"]}).json()
    assert len(stored) == 1
    finding = stored[0]
    assert finding["cvss_score"] == 5.4
    assert finding["cvss_vector"] == record["cvss_vector"]
    assert finding["cwe"] == record["cwe"] and finding["cves"] == record["cves"]
    assert finding["business_impact"] == record["business_impact"]
    report_id = client.get(ROOT + "/reports").json()[0]["id"]
    content = client.get(f"{ROOT}/reports/{report_id}").json()["content"]
    assert content["findings"][0]["business_impact"] == record["business_impact"]
    assert content["findings"][0]["false_positive_notes"] == record["false_positive_notes"]
    md = client.get(f"{ROOT}/reports/{report_id}/download?format=md").text
    html = client.get(f"{ROOT}/reports/{report_id}/download?format=html").text
    pdf = client.get(f"{ROOT}/reports/{report_id}/download?format=pdf").content
    assert "Business impact: Business impact field remains distinct." in md
    assert "Business impact: Business impact field remains distinct." in html
    assert pdf.startswith(b"%PDF")
