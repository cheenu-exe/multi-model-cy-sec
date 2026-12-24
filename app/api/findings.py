from fastapi import APIRouter, HTTPException, Query

from app.database import models
from app.models.schemas import Finding

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=list[Finding])
def list_findings(
    job_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return models.list_findings(job_id, severity, status, limit, offset)


@router.get("/{finding_id}", response_model=Finding)
def get_finding(finding_id: str):
    if not (finding := models.get_finding(finding_id)):
        raise HTTPException(404, "Finding not found")
    return finding
