"""Versioned API and persistence schemas. Unknown vulnerability fields are rejected."""

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

Short = Annotated[str, Field(min_length=1, max_length=1000)]
EvidenceText = Annotated[str, StringConstraints(strip_whitespace=False, min_length=1, max_length=12000)]
Severity = Literal["info", "low", "medium", "high", "critical"]
ValidationStatus = Literal["potential", "validated", "false_positive", "inconclusive"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Record(Strict):
    """Operator-submitted candidate finding. Metadata survives API -> DB -> report."""
    title: str = Field(min_length=1, max_length=200)
    evidence: EvidenceText
    severity: Severity = "info"
    status: ValidationStatus = "potential"
    confidence: Literal["low", "medium", "high"] = "low"
    description: str = Field(default="", max_length=4000)
    impact: str = Field(default="", max_length=2000)
    remediation: str = Field(default="", max_length=2000)
    reference: str = Field(default="", max_length=500)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = Field(default=None, max_length=200)
    cwe: list[str] = Field(default_factory=list, max_length=20)
    cves: list[str] = Field(default_factory=list, max_length=20)
    owasp: str = Field(default="", max_length=200)
    business_impact: str = Field(default="", max_length=2000)
    false_positive_notes: str = Field(default="", max_length=2000)

    @field_validator("evidence")
    @classmethod
    def nonempty(cls, v):
        if not v.strip():
            raise ValueError("Evidence must include text")
        return v

    @field_validator("cwe")
    @classmethod
    def valid_cwe(cls, values):
        if any(not x.startswith("CWE-") or not x[4:].isdigit() for x in values):
            raise ValueError("CWE values must use CWE-NNN format")
        return values

    @field_validator("cves")
    @classmethod
    def valid_cve(cls, values):
        import re
        if any(not re.fullmatch(r"CVE-\d{4}-\d{4,7}", x) for x in values):
            raise ValueError("CVE values must use CVE-YYYY-NNNN format")
        return values


class Options(Strict):
    require_approval: bool = True
    active_scan: bool = False
    source_job_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    records: list[Record] = Field(default_factory=list, max_length=20)


class JobRequest(Strict):
    target: str = Field(min_length=1, max_length=253, examples=["lab.example.test"])
    options: Options = Field(default_factory=Options)


class AgentRunRequest(Strict):
    target: str | None = Field(default=None, min_length=1, max_length=253)
    source_job_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    options: Options = Field(default_factory=Options)


class Evidence(Strict):
    id: str
    job_id: str
    source_agent: str
    tool: str
    evidence_type: str
    timestamp: str
    target: str
    output_reference: str
    summary: str
    data: str
    sha256: str
    validation_status: str = "unreviewed"
    demo: bool = False


class Asset(Strict):
    type: str = "host"
    value: str
    details: dict[str, Any] = Field(default_factory=dict)


class Finding(Strict):
    id: str
    job_id: str
    title: str
    description: str = ""
    asset: str
    severity: Severity
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cvss_vector: str | None = None
    cwe: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    owasp: str = ""
    confidence: Literal["low", "medium", "high"] = "low"
    status: ValidationStatus = "potential"
    evidence_ids: list[str] = Field(default_factory=list)
    impact: str = ""
    business_impact: str = ""
    remediation: str = ""
    false_positive_notes: str = ""
    fingerprint: str = ""
    demo: bool = False
    created_at: str | None = None


class Stage(Strict):
    agent: str
    model: str
    provider: str
    output: dict[str, str]
    evidence_ids: list[str]
    status: str = "completed"
    errors: list[str] = Field(default_factory=list)
    demo: bool


class Probe(Strict):
    agent_name: Literal["recon", "vapt", "pentest", "report"]


class Job(BaseModel):
    id: str
    target: str
    kind: str
    status: Literal["queued", "running", "awaiting_approval", "completed", "failed", "cancelled"]
    stage: str | None
    options: dict[str, Any]
    approved: bool
    cancel_requested: bool
    demo: bool
    error: str | None
    created_at: str
    started_at: str | None
    finished_at: str | None
    result: dict[str, Any] | None = None


class Agent(BaseModel):
    name: str
    role: str
    description: str
    system_prompt: str
    tools: list[dict[str, Any]]
    inputs: str
    outputs: str
    max_steps: int


class ReportSummary(BaseModel):
    id: str
    job_id: str
    demo: bool
    created_at: str


class ReviewData(Strict):
    assets: list[Asset] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    stages: list[Stage] = Field(default_factory=list)


AssessmentData = ReviewData
