"""Typed persistence helpers. SQL is parameterised and evidence rows are append-only."""

import hashlib
import json
import uuid
from datetime import datetime, timezone

from app.database.database import connect


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id() -> str:
    return uuid.uuid4().hex


def canonical_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _job(row):
    if row is None:
        return None
    job = dict(row)
    job["options"] = json.loads(job["options"])
    job["result"] = json.loads(job["result"]) if job.get("result") else None
    for key in ("approved", "cancel_requested", "demo"):
        job[key] = bool(job[key])
    return job


# Jobs -----------------------------------------------------------------------
def insert_job(target, kind, options, demo) -> str:
    job_id = new_id()
    with connect() as c:
        c.execute(
            "INSERT INTO jobs(id,target,kind,status,options,demo,created_at) VALUES(?,?,?,'queued',?,?,?)",
            (job_id, target, kind, canonical_json(options), int(demo), now()),
        )
    return job_id


def get_job(job_id):
    with connect() as c:
        return _job(c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())


def list_jobs(status=None, limit=50, offset=0):
    with connect() as c:
        rows = c.execute(
            "SELECT id,target,kind,status,stage,approved,cancel_requested,demo,error,created_at,started_at,finished_at,"
            "json_remove(options,'$.records','$.profiles') AS options,NULL AS result FROM jobs "
            "WHERE (? IS NULL OR status=?) ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?",
            (status, status, limit, offset),
        ).fetchall()
    return [_job(r) for r in rows]


def claim_next_job():
    """Atomically claim the oldest queued job; one worker process is expected."""
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT id FROM jobs WHERE status='queued' ORDER BY created_at,rowid LIMIT 1").fetchone()
        if row is None:
            return None
        changed = c.execute(
            "UPDATE jobs SET status='running',started_at=COALESCE(started_at,?) WHERE id=? AND status='queued'",
            (now(), row["id"]),
        ).rowcount
        if not changed:
            return None
    return get_job(row["id"])


def set_job_state(job_id, status, *, stage=None, result=None, error=None, finished=False):
    with connect() as c:
        c.execute(
            "UPDATE jobs SET status=?,stage=?,result=COALESCE(?,result),error=?,finished_at=? WHERE id=?",
            (status, stage, result, error, now() if finished else None, job_id),
        )


def fail_interrupted_jobs() -> int:
    with connect() as c:
        ts = now()
        c.execute(
            "UPDATE stage_runs SET status='failed',error='Interrupted by restart',finished_at=? WHERE status='running'",
            (ts,),
        )
        return c.execute(
            "UPDATE jobs SET status='failed',finished_at=?,error='Interrupted by a server restart. Partial results are kept; submit a new job to retry.' WHERE status='running'",
            (ts,),
        ).rowcount


def job_counts():
    with connect() as c:
        return {r[0]: r[1] for r in c.execute("SELECT status,COUNT(*) FROM jobs GROUP BY status")}


# Assets and findings --------------------------------------------------------
def add_asset(job_id, asset_type, value, details=None):
    with connect() as c:
        c.execute(
            "INSERT OR IGNORE INTO assets(job_id,type,value,details) VALUES(?,?,?,?)",
            (job_id, asset_type, value, canonical_json(details or {})),
        )


def list_assets(job_id):
    with connect() as c:
        rows = c.execute("SELECT type,value,details FROM assets WHERE job_id=? ORDER BY id", (job_id,)).fetchall()
    return [{"type": r["type"], "value": r["value"], "details": json.loads(r["details"] or "{}") } for r in rows]


def save_finding(finding):
    data = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
    with connect() as c:
        c.execute(
            "INSERT OR IGNORE INTO findings(id,job_id,fingerprint,severity,status,data,created_at) VALUES(?,?,?,?,?,?,?)",
            (data["id"], data["job_id"], data["fingerprint"], data["severity"], data["status"], canonical_json(data), data.get("created_at") or now()),
        )


def _finding(row):
    if row is None:
        return None
    data = json.loads(row["data"])
    data.setdefault("fingerprint", row["fingerprint"])
    data.setdefault("severity", row["severity"])
    data.setdefault("status", row["status"])
    data.setdefault("id", row["id"])
    data.setdefault("job_id", row["job_id"])
    data.setdefault("created_at", row["created_at"])
    return data


def list_findings(job_id=None, severity=None, status=None, limit=100, offset=0):
    with connect() as c:
        rows = c.execute(
            "SELECT * FROM findings WHERE (? IS NULL OR job_id=?) AND (? IS NULL OR severity=?) AND (? IS NULL OR status=?) "
            "ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (job_id, job_id, severity, severity, status, status, limit, offset),
        ).fetchall()
    return [_finding(r) for r in rows]



def update_finding(finding):
    data = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
    with connect() as c:
        c.execute(
            "UPDATE findings SET severity=?,status=?,data=? WHERE id=?",
            (data["severity"], data["status"], canonical_json(data), data["id"]),
        )

def get_finding(finding_id):
    with connect() as c:
        row = c.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    return _finding(row)


# Immutable evidence register -------------------------------------------------
def add_evidence(item):
    data = item.model_dump() if hasattr(item, "model_dump") else dict(item)
    from app.security.redaction import sanitize_evidence_data
    data["data"] = sanitize_evidence_data(str(data.get("data", "")))
    # Hash the exact canonical payload as persisted, not a derived summary.
    content = canonical_json(data)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    with connect() as c:
        c.execute("INSERT INTO evidence(id,job_id,content,sha256) VALUES(?,?,?,?)", (data["id"], data["job_id"], content, digest))
    return {**data, "sha256": digest}


def _evidence(row):
    if row is None:
        return None
    data = json.loads(row["content"])
    data.setdefault("source_agent", "legacy")
    data.setdefault("evidence_type", "legacy")
    data.setdefault("validation_status", "unreviewed")
    data.setdefault("output_reference", data.get("id", ""))
    data.setdefault("demo", False)
    return {**data, "sha256": row["sha256"]}


def get_evidence(evidence_id):
    with connect() as c:
        row = c.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    return _evidence(row)


def list_evidence(job_id=None, limit=200, offset=0):
    with connect() as c:
        rows = c.execute(
            "SELECT * FROM evidence WHERE (? IS NULL OR job_id=?) ORDER BY rowid LIMIT ? OFFSET ?",
            (job_id, job_id, limit, offset),
        ).fetchall()
    return [_evidence(r) for r in rows]


def verify_evidence(evidence_id):
    with connect() as c:
        row = c.execute("SELECT content,sha256 FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    if not row:
        return {"exists": False, "valid": False, "reason": "not_found"}
    actual = hashlib.sha256(row["content"].encode("utf-8")).hexdigest()
    return {"exists": True, "valid": actual == row["sha256"], "stored_sha256": row["sha256"], "actual_sha256": actual}


# Reports / agents / approved targets ---------------------------------------
def add_report(job_id, demo, content):
    report_id = content.get("report_id") or new_id()
    content = {**content, "report_id": report_id}
    with connect() as c:
        c.execute("INSERT INTO reports VALUES(?,?,?,?,?)", (report_id, job_id, int(demo), canonical_json(content), now()))
    return report_id


def list_reports(limit=50, offset=0):
    with connect() as c:
        rows = c.execute("SELECT id,job_id,demo,created_at FROM reports ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
    return [{**dict(r), "demo": bool(r["demo"])} for r in rows]


def get_report(report_id):
    with connect() as c:
        row = c.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
    return {**dict(row), "demo": bool(row["demo"]), "content": json.loads(row["content"])} if row else None


def save_agent(name, role, description, tools):
    with connect() as c:
        c.execute("INSERT OR REPLACE INTO agents VALUES(?,?,?,?)", (name, role, description, canonical_json(tools)))


def list_targets():
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT * FROM approved_targets ORDER BY host")]


def add_target(host, cidr=None, allow_subdomains=False, note=""):
    with connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO approved_targets(host,cidr,allow_subdomains,note,created_at) VALUES(?,?,?,?,?)",
            (host, cidr, int(allow_subdomains), note[:500], now()),
        )


def remove_target(host) -> bool:
    with connect() as c:
        return c.execute("DELETE FROM approved_targets WHERE host=?", (host,)).rowcount == 1


def add_log(job_id, actor, event, detail=""):
    with connect() as c:
        c.execute("INSERT INTO execution_logs(job_id,ts,actor,event,detail) VALUES(?,?,?,?,?)", (job_id, now(), actor, event, detail[:4000]))


def get_logs(job_id):
    with connect() as c:
        return [dict(r) for r in c.execute("SELECT ts,actor,event,detail FROM execution_logs WHERE job_id=? ORDER BY id LIMIT 500", (job_id,))]


def save_stage(job_id, agent, model, status, *, output=None, error=None, started=None, finished=None):
    with connect() as c:
        c.execute(
            "INSERT INTO stage_runs(job_id,agent,model,status,started_at,finished_at,output,error) VALUES(?,?,?,?,?,?,?,?) "
            "ON CONFLICT(job_id,agent) DO UPDATE SET model=excluded.model,status=excluded.status,finished_at=excluded.finished_at,output=excluded.output,error=excluded.error",
            (job_id, agent, model, status, started or now(), finished, canonical_json(output) if output is not None else None, error),
        )


def record_model_usage(job_id, agent, provider, model, duration_ms, status, input_tokens=None, output_tokens=None):
    with connect() as c:
        c.execute(
            "INSERT INTO model_usage(job_id,agent,provider,model,input_tokens,output_tokens,duration_ms,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (job_id, agent, provider, model, input_tokens, output_tokens, duration_ms, status, now()),
        )
