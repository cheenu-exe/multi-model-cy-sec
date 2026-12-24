from fastapi import APIRouter, HTTPException, Query
from app.database import models
from app.evidence import get as get_evidence, list_for_job, verify as verify_evidence
from app.models.schemas import Evidence

router = APIRouter(prefix="/evidence", tags=["evidence"])


@router.get("", response_model=list[Evidence])
def list_items(job_id: str | None = None, limit: int = Query(200, ge=1, le=500), offset: int = Query(0, ge=0)):
    return list_for_job(job_id, limit=limit, offset=offset) if job_id else [Evidence.model_validate(x) for x in models.list_evidence(limit=limit, offset=offset)]


@router.get("/{evidence_id}", response_model=Evidence)
def get_item(evidence_id: str):
    item = get_evidence(evidence_id)
    if not item:
        raise HTTPException(404, "Evidence not found")
    return item


@router.get("/{evidence_id}/verify")
def verify(evidence_id: str):
    result = verify_evidence(evidence_id)
    if not result["exists"]:
        raise HTTPException(404, "Evidence not found")
    return result
