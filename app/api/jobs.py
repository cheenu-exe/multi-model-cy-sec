from fastapi import APIRouter, HTTPException, Query

from app.database import models
from app.models.schemas import Evidence, Job, JobRequest
from app.orchestrator import manager

router = APIRouter(prefix="/jobs", tags=["jobs"])


def slim(job):
    if job:
        job["options"] = {k: v for k, v in job["options"].items() if k not in ("records", "profiles")}
    if job and job["result"]:
        job["result"] = {k: v for k, v in job["result"].items() if k != "context"}
    return job


@router.post("", response_model=Job, status_code=202)
def create(body: JobRequest):
    return slim(manager.create_job("assessment", body.target, body.options.model_dump()))


@router.get("", response_model=list[Job])
def list_jobs(status: str | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return [slim({**j, "result": None}) for j in models.list_jobs(status, limit, offset)]


@router.get("/{job_id}", response_model=Job)
def get_job(job_id: str):
    if not (job := models.get_job(job_id)):
        raise HTTPException(404, "Job not found")
    return slim(job)


@router.get("/{job_id}/logs")
def logs(job_id: str):
    if not models.get_job(job_id):
        raise HTTPException(404, "Job not found")
    return models.get_logs(job_id)


@router.post("/{job_id}/cancel", response_model=Job)
def cancel(job_id: str):
    return slim(manager.cancel(job_id))


@router.post("/{job_id}/approve", response_model=Job)
def approve(job_id: str):
    return slim(manager.approve(job_id))


@router.get("/{job_id}/evidence", response_model=list[Evidence])
def evidence(job_id: str):
    if not models.get_job(job_id):
        raise HTTPException(404, "Job not found")
    return models.list_evidence(job_id=job_id)


@router.get("/{job_id}/stages")
def stages(job_id: str):
    from app.database.database import connect
    if not models.get_job(job_id):
        raise HTTPException(404, "Job not found")
    with connect() as c:
        return [dict(row) for row in c.execute("SELECT agent,model,started_at,finished_at,status,error FROM stage_runs WHERE job_id=? ORDER BY rowid", (job_id,))]
