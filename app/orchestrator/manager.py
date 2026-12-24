"""Job creation, local allowlist enforcement and operator approval transitions."""

import sqlite3

from app.config import get_settings, profile_snapshot
from app.database import models
from app.database.database import connect
from app.models import provider
from app.models.schemas import Options
from app.orchestrator.workflow import AGENTS, stages_for
from app.security.audit import audit, redact
from app.security.scope import ScopeError, authorize
from app.workers.job_worker import worker


class JobError(Exception):
    def __init__(self, status_code, message):
        super().__init__(message)
        self.status_code = status_code


def register_agents():
    # The old v2 labels are registry metadata, not assessment history.
    with connect() as c:
        c.execute("DELETE FROM agents WHERE name IN ('inventory','priority','review')")
    for spec in AGENTS.values():
        models.save_agent(spec.name, spec.role, spec.description, ["bounded-assessment-context"])


def create_job(kind, target, options):
    s = get_settings()
    if kind not in ("assessment", *AGENTS.keys()):
        raise JobError(404, "Unknown workflow or agent")
    try:
        opts = Options.model_validate(options)
        options = opts.model_dump()
    except Exception:
        raise JobError(422, "Invalid job options") from None

    source_id = options.get("source_job_id")
    if source_id and kind == "assessment":
        raise JobError(422, "source_job_id is supported only for individual agent runs")
    if source_id:
        source = models.get_job(source_id)
        if not source or source["status"] != "completed" or source["demo"] != s.demo or not source.get("result", {}).get("context"):
            raise JobError(400, "Choose a completed assessment from the same data mode")
        if target and target != source["target"]:
            raise JobError(400, "A derived agent run must use the source assessment target")
        target = source["target"]
    elif kind in ("vapt", "pentest", "report"):
        raise JobError(400, f"{kind} requires source_job_id for an evidence-backed run")

    if not target:
        raise JobError(400, "Target is required")
    try:
        target = authorize(target, s.demo)
    except ScopeError as exc:
        raise JobError(403, str(exc)) from None

    if options.get("active_scan"):
        if s.demo:
            raise JobError(400, "Demo mode cannot launch scanners")
        if not s.active_scanning_enabled:
            raise JobError(403, "Active scanning is disabled. Set ACTIVE_SCANNING_ENABLED=true after reviewing SECURITY.md")
        if not options.get("require_approval", True):
            raise JobError(422, "Active validation always requires operator approval")
    if kind == "pentest" and not options.get("active_scan"):
        raise JobError(422, "Pentest Agent requires active_scan=true and explicit operator approval")

    stage_names = stages_for(kind, options)
    for name in stage_names:
        if problem := provider.config_problem(s.profiles[name]):
            raise JobError(503, name + ": " + problem)
    if redact(str(options)) != str(options):
        raise JobError(422, "Remove credentials from job options")
    options["profiles"] = profile_snapshot()
    try:
        jid = models.insert_job(target, kind, options, s.demo)
    except sqlite3.IntegrityError:
        raise JobError(409, "An active job already exists for this target and workflow") from None
    models.add_log(jid, "api", "job_created", f"kind={kind}; active_scan={bool(options.get('active_scan'))}")
    audit("job_created", kind, jid, "api")
    worker.wake()
    return models.get_job(jid)


def transition(jid, approval):
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT status,stage FROM jobs WHERE id=?", (jid,)).fetchone()
        if not row:
            raise JobError(404, "Job not found")
        if approval:
            if row[0] != "awaiting_approval" or row[1] != "pentest":
                raise JobError(409, "Job is not awaiting pentest approval")
            c.execute("INSERT OR REPLACE INTO approvals VALUES(?,?,'api')", (jid, models.now()))
            c.execute("UPDATE jobs SET approved=1,status='queued' WHERE id=?", (jid,))
        else:
            if row[0] not in ("awaiting_approval", "running", "queued"):
                raise JobError(409, "Job is already final")
            c.execute("UPDATE jobs SET cancel_requested=1,status='cancelled',finished_at=? WHERE id=?", (models.now(), jid))
            c.execute("UPDATE stage_runs SET status='cancelled',finished_at=? WHERE job_id=? AND status='running'", (models.now(), jid))
    audit("approved" if approval else "cancelled", "pentest" if approval else "", jid, "api")
    worker.wake()
    return models.get_job(jid)


def approve(jid):
    return transition(jid, True)


def cancel(jid):
    return transition(jid, False)
