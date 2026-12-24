from pydantic import Field
from app.agents.base import Advice, AgentSpec


class ReconAdvice(Advice):
    surface_notes: str = Field(min_length=1, max_length=600)


SPEC = AgentSpec(
    name="recon", role="Recon Agent",
    description="Performs allowlisted DNS reconnaissance and optional bounded active discovery.",
    system_prompt="You are the PARS reconnaissance analyst. Summarize only collected DNS, port, service, technology and HTTP observations.",
    output=ReconAdvice, field="surface_notes",
    local="Review DNS answers and scanner availability before expanding the authorized assessment scope.",
)
