from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, Response

from app.database import models
from app.models.schemas import ReportSummary
from app.reports import html, markdown, pdf

router = APIRouter(prefix="/reports", tags=["reports"])


def _report(report_id):
    if not (report := models.get_report(report_id)):
        raise HTTPException(404, "Report not found")
    return report


@router.get("", response_model=list[ReportSummary])
def list_reports(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    return models.list_reports(limit, offset)


@router.get("/{report_id}")
def get_report(report_id: str):
    return _report(report_id)


@router.get("/{report_id}/download")
def download(report_id: str, format: Literal["json", "md", "html", "pdf"] = "md"):
    report = _report(report_id)
    content = report["content"]
    headers = {"Content-Disposition": f'attachment; filename="report-{report["id"]}.{format}"'}
    if format == "json":
        return JSONResponse(content, headers=headers)
    render, media = {
        "md": (markdown.render, "text/markdown"),
        "html": (html.render, "text/html"),
        "pdf": (pdf.render, "application/pdf"),
    }[format]
    return Response(render(content), media_type=media, headers=headers)
