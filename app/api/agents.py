from fastapi import APIRouter, HTTPException

from app.api.jobs import slim
from app.models.schemas import Agent, AgentRunRequest, Job
from app.orchestrator import manager
from app.orchestrator.workflow import AGENTS

router = APIRouter(prefix="/agents", tags=["agents"])


def describe(spec):
    return {
        "name": spec.name, "role": spec.role, "description": spec.description,
        "system_prompt": spec.system_prompt,
        "inputs": "Allowlisted target and bounded evidence context",
        "outputs": spec.field,
        "max_steps": 1,
        "tools": [{"name": "bounded-assessment-context", "active": True}],
    }


def _spec(name):
    if name not in AGENTS:
        raise HTTPException(404, "Unknown agent")
    return AGENTS[name]


@router.get("", response_model=list[Agent])
def list_agents():
    return [describe(spec) for spec in AGENTS.values()]


@router.get("/{agent_name}", response_model=Agent)
def get_agent(agent_name: str):
    return describe(_spec(agent_name))


@router.post("/{agent_name}/run", response_model=Job, status_code=202)
def run(agent_name: str, body: AgentRunRequest):
    """Queue one agent. Analysis agents require a completed source assessment."""
    _spec(agent_name)
    return slim(manager.create_job(agent_name, body.target, {**body.options.model_dump(), "source_job_id": body.source_job_id}))
