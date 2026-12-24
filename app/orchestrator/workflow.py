"""Sequential four-agent workflow: Recon -> VAPT -> approved validation -> Report."""

import hashlib
import json

from app.agents import pentest_agent, recon_agent, report_agent, vapt_agent
from app.agents.base import run_agent
from app.config import get_settings, profile_snapshot
from app.database import models
from app.evidence import append as append_evidence
from app.database.database import connect
from app.models import provider
from app.models.schemas import Asset, Evidence, Finding, Record, ReviewData, Stage
from app.security import scope
from app.security.audit import audit
from app.tools import pentest as pentest_tools, recon as recon_tools, vapt as vapt_tools

AGENTS = {m.SPEC.name: m.SPEC for m in (recon_agent, vapt_agent, pentest_agent, report_agent)}


def stages_for(kind, options):
    if kind == "assessment":
        order = ["recon", "vapt"]
        if options.get("active_scan"):
            order.append("pentest")
        order.append("report")
        return order
    return [kind]


def _as_data(raw):
    """Normalize v2 review snapshots into the restored four-role schema."""
    if not isinstance(raw, dict):
        raise provider.ProviderError("Source assessment context is malformed")
    normalized = dict(raw)
    legacy_roles = {"inventory": "recon", "priority": "vapt", "review": "pentest"}

    normalized["assets"] = [
        {"type": asset.get("type", "case"), "value": asset["value"], "details": asset.get("details", {})}
        for asset in normalized.get("assets", [])
    ]
    normalized["evidence"] = []
    for original in raw.get("evidence", []):
        item = dict(original)
        item["source_agent"] = legacy_roles.get(item.get("source_agent"), item.get("source_agent", "legacy"))
        item.setdefault("evidence_type", "legacy")
        item.setdefault("sha256", "")
        item.setdefault("validation_status", "unreviewed")
        item.setdefault("output_reference", item.get("id", ""))
        normalized["evidence"].append(item)

    finding_fields = set(Finding.model_fields)
    normalized["findings"] = []
    for original in raw.get("findings", []):
        item = {key: value for key, value in dict(original).items() if key in finding_fields}
        item.setdefault("description", "")
        item.setdefault("cvss_score", None)
        item.setdefault("cvss_vector", None)
        item.setdefault("cwe", [])
        item.setdefault("cves", [])
        item.setdefault("owasp", "")
        item.setdefault("confidence", "low")
        item.setdefault("status", "potential")
        item.setdefault("evidence_ids", [])
        item.setdefault("impact", "")
        item.setdefault("business_impact", item.get("impact", ""))
        item.setdefault("remediation", "")
        item.setdefault("false_positive_notes", "")
        item.setdefault("fingerprint", "")
        item.setdefault("demo", False)
        normalized["findings"].append(item)

    normalized["stages"] = []
    for original in raw.get("stages", []):
        item = dict(original)
        item["agent"] = legacy_roles.get(item.get("agent"), item.get("agent"))
        item.setdefault("errors", [])
        item.setdefault("status", "completed")
        normalized["stages"].append(item)
    return ReviewData.model_validate(normalized)


def _evidence(job, entry):
    eid = models.new_id()
    raw = {
        "id": eid,
        "job_id": job["id"],
        "source_agent": entry.get("source_agent", "recon"),
        "tool": entry.get("tool", "unknown"),
        "evidence_type": entry.get("evidence_type", "observation"),
        "timestamp": models.now(),
        "target": job["target"],
        "output_reference": entry.get("output_reference", eid),
        "summary": entry.get("summary", "Assessment observation")[:500],
        "data": str(entry.get("data", ""))[:12000],
        "sha256": "",
        "validation_status": entry.get("validation_status", "unreviewed"),
        "demo": bool(job["demo"]),
    }
    return append_evidence(raw)


def _import_operator_records(job, data):
    for item in job["options"].get("records", []):
        record = Record.model_validate(item)
        evidence = _evidence(job, {
            "source_agent": "operator", "tool": "operator-submission", "evidence_type": "operator_record",
            "summary": record.title, "data": record.evidence, "output_reference": record.reference or "",
        })
        fields = record.model_dump(exclude={"evidence", "reference"})
        fingerprint = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        finding = Finding(
            id=models.new_id(), job_id=job["id"], title=record.title, description=record.description,
            asset=job["target"], severity=record.severity, cvss_score=record.cvss_score,
            cvss_vector=record.cvss_vector, cwe=record.cwe, cves=record.cves, owasp=record.owasp,
            confidence=record.confidence, status=record.status, evidence_ids=[evidence.id],
            impact=record.impact, business_impact=record.business_impact or record.impact,
            remediation=record.remediation, false_positive_notes=record.false_positive_notes,
            fingerprint=fingerprint, demo=job["demo"], created_at=models.now(),
        )
        data.evidence.append(evidence)
        data.findings.append(finding)
        models.save_finding(finding)


def _load_initial_data(job):
    source_id = job["options"].get("source_job_id")
    if source_id:
        source = models.get_job(source_id)
        if not source or not source.get("result") or not source["result"].get("context"):
            raise provider.ProviderError("Source assessment context is unavailable")
        data = _as_data(source["result"]["context"])

        # A derived agent run is a new assessment record. Copy immutable evidence
        # and findings so validation never changes the completed source job.
        evidence_ids = {}
        copied_evidence = []
        for original in data.evidence:
            raw = original.model_dump()
            old_id = raw["id"]
            raw.update({"id": models.new_id(), "job_id": job["id"], "sha256": ""})
            raw["summary"] = f"Inherited from source evidence {old_id}: {raw['summary']}"[:500]
            saved = append_evidence(raw)
            evidence_ids[old_id] = saved.id
            copied_evidence.append(saved)
        data.evidence = copied_evidence

        copied_findings = []
        for original in data.findings:
            copied = original.model_copy(update={
                "id": models.new_id(),
                "job_id": job["id"],
                "evidence_ids": [evidence_ids.get(eid, eid) for eid in original.evidence_ids],
                "created_at": models.now(),
            })
            models.save_finding(copied)
            copied_findings.append(copied)
        data.findings = copied_findings

        for asset in data.assets:
            models.add_asset(job["id"], asset.type, asset.value, asset.details)

        order = ["recon", "vapt", "pentest", "report"]
        stage_limit = order.index(job["kind"])
        data.stages = [
            stage.model_copy(update={"evidence_ids": [evidence_ids.get(eid, eid) for eid in stage.evidence_ids]})
            for stage in data.stages
            if stage.agent in order and order.index(stage.agent) < stage_limit
        ]
    else:
        data = ReviewData()
    _import_operator_records(job, data)
    return data


def snapshot(data, job, report_id=None):
    return json.dumps({
        "demo": job["demo"], "report_id": report_id,
        "stages": [s.model_dump() for s in data.stages],
        "finding_count": len(data.findings),
        "context": data.model_dump(),
    }, ensure_ascii=False, separators=(",", ":"))


def _persist_data(job, data, stage_name, *, final=False, error=None):
    with connect() as c:
        c.execute(
            "UPDATE jobs SET result=?,status=?,stage=?,error=?,finished_at=? WHERE id=? AND status IN ('running','awaiting_approval')",
            (snapshot(data, job), "completed" if final else "running", None if final else stage_name, error, models.now() if final else None, job["id"]),
        )


def _run_recon(job, data, cancel_check):
    if job["demo"]:
        pinned = []
    else:
        pinned = scope.resolve_authorized(job["target"], demo=False)
    raw_evidence, raw_assets = recon_tools.collect(job["target"], pinned, bool(job["options"].get("active_scan")), job["demo"], cancel_check)
    known_assets = {(asset.type, asset.value) for asset in data.assets}
    for asset in raw_assets:
        key = (asset["type"], asset["value"])
        models.add_asset(job["id"], asset["type"], asset["value"], asset.get("details", {}))
        if key not in known_assets:
            data.assets.append(Asset.model_validate(asset))
            known_assets.add(key)
    for item in raw_evidence:
        data.evidence.append(_evidence(job, item))
    return pinned


def _run_vapt(job, data, pinned, cancel_check):
    evidence_rows = [e.model_dump() for e in data.evidence]
    evidence_rows = vapt_tools.collect(job, pinned, evidence_rows, cancel_check)
    for row in evidence_rows:
        if row.get("source_agent") == "vapt" and row.get("tool") == "nikto":
            data.evidence.append(_evidence(job, row))
    candidates = vapt_tools.analyze(job, [e.model_dump() for e in data.evidence])
    existing = {f.fingerprint for f in data.findings}
    for finding in candidates:
        if finding.fingerprint not in existing:
            data.findings.append(finding)
            models.save_finding(finding)


def execute(job):
    jid = job["id"]
    cancelled = lambda: (lambda current: not current or current["status"] == "cancelled" or current["cancel_requested"])(models.get_job(jid))
    current_stage = "initialization"
    try:
        settings = get_settings()
        if job["options"].get("profiles") != profile_snapshot():
            raise provider.ProviderError("Model configuration changed after job creation. Submit a new job.")
        scope.authorize(job["target"], job["demo"])
        if job["options"].get("active_scan"):
            if not settings.active_scanning_enabled:
                raise provider.ProviderError("Active scanning is disabled by configuration")
            if not job["options"].get("require_approval", True):
                raise provider.ProviderError("Active validation approval cannot be disabled")
        data = _as_data(job["result"]["context"]) if job.get("result") and job["result"].get("context") else _load_initial_data(job)
        pinned = []
        if any(s.agent == "recon" for s in data.stages) and not job["demo"]:
            dns_item = next((e for e in data.evidence if e.tool == "system-resolver"), None)
            if dns_item:
                try:
                    original = json.loads(dns_item.data).get("addresses", [])
                except (json.JSONDecodeError, AttributeError):
                    original = []
                pinned = scope.verify_pinned_resolution(job["target"], original, demo=False) if original else scope.resolve_authorized(job["target"], demo=False)
            else:
                pinned = scope.resolve_authorized(job["target"], demo=False)
        for name in stages_for(job["kind"], job["options"]):
            current_stage = name
            latest = models.get_job(jid)
            if not latest or latest["status"] == "cancelled":
                return
            if job["kind"] == "assessment" and any(s.agent == name for s in data.stages):
                continue
            if name == "pentest" and not job.get("approved"):
                _persist_data(job, data, name)
                with connect() as c:
                    c.execute("UPDATE jobs SET status='awaiting_approval',stage='pentest' WHERE id=? AND status='running'", (jid,))
                models.add_log(jid, "orchestrator", "approval_requested", "Pentest validation is waiting for explicit operator approval")
                audit("approval_requested", "pentest", jid)
                return

            p = settings.profiles[name]
            models.save_stage(jid, name, p.model, "running")
            audit("stage_start", name, jid)
            if name == "recon":
                pinned = _run_recon(job, data, cancelled)
            elif name == "vapt":
                if not pinned and not job["demo"]:
                    pinned = scope.resolve_authorized(job["target"], demo=False)
                _run_vapt(job, data, pinned, cancelled)
            elif name == "pentest":
                if not pinned and not job["demo"]:
                    pinned = scope.resolve_authorized(job["target"], demo=False)
                updated, new_evidence = pentest_tools.validate(job, pinned, [f.model_dump() for f in data.findings], [e.model_dump() for e in data.evidence], cancelled)
                data.findings = [Finding.model_validate(f) for f in updated]
                for item in new_evidence:
                    # Validation utility already registered it; use returned hash and append to context.
                    data.evidence.append(Evidence.model_validate(item))
                for finding in data.findings:
                    models.update_finding(finding)
            latest = models.get_job(jid)
            if not latest or latest["status"] == "cancelled":
                return
            stage = run_agent(AGENTS[name], data, job_id=jid)
            latest = models.get_job(jid)
            if not latest or latest["status"] == "cancelled":
                return
            data.stages = [existing for existing in data.stages if existing.agent != name]
            data.stages.append(Stage.model_validate(stage))
            models.save_stage(jid, name, p.model, "completed", output=stage.model_dump(), finished=models.now())
            audit("stage_completed", name, jid)
            if name == "report":
                report = report_agent.build(job, data)
                report_id = models.add_report(jid, job["demo"], report)
                _persist_data(job, data, name, final=True)
                with connect() as c:
                    c.execute("UPDATE jobs SET result=? WHERE id=?", (snapshot(data, job, report_id), jid))
                return
            _persist_data(job, data, name)
        # Single-agent jobs complete after their selected stage.
        if job["kind"] != "assessment":
            _persist_data(job, data, current_stage, final=True)
    except Exception as exc:
        msg = (str(exc) if isinstance(exc, (provider.ProviderError, scope.ScopeError)) else "Stage failed: " + type(exc).__name__)[:500]
        with connect() as c:
            c.execute("UPDATE jobs SET status='failed',error=?,finished_at=? WHERE id=? AND status IN ('running','awaiting_approval')", (msg, models.now(), jid))
            c.execute("UPDATE stage_runs SET status='failed',error=?,finished_at=? WHERE job_id=? AND status='running'", (msg, models.now(), jid))
        models.add_log(jid, "orchestrator", "job_failed", msg)
        audit("job_failed", msg, jid)
