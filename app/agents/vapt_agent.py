from pydantic import Field
from app.agents.base import Advice, AgentSpec


class VAPTAdvice(Advice):
    risk_notes: str = Field(min_length=1, max_length=600)


SPEC = AgentSpec(
    name="vapt", role="Vulnerability Assessment Agent",
    description="Correlates scanner evidence, maps supported findings to OWASP/CWE and flags uncertainty.",
    system_prompt="You are the PARS VAPT analyst. Distinguish observations from potential vulnerabilities. Never infer CVEs or scores without direct supporting evidence.",
    output=VAPTAdvice, field="risk_notes",
    local="Triage candidates by evidence quality and business relevance; verify uncertain observations manually.",
)
