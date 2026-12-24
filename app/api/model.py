from fastapi import APIRouter, HTTPException
from app.agents.base import run_agent
from app.database import models
from app.models import provider
from app.models.schemas import Probe, ReviewData
from app.orchestrator.workflow import AGENTS

router = APIRouter(tags=["models"])


@router.get("/models")
@router.get("/models/status")
def profiles():
    return [provider.status(name) for name in AGENTS]


@router.get("/models/{agent_name}")
def get_one(agent_name: str):
    if agent_name not in AGENTS:
        raise HTTPException(404, "Unknown agent")
    return provider.status(agent_name)


@router.get("/model/status", deprecated=True)
def legacy_status():
    return get_one("report")


@router.post("/models/test")
def test_model(body: Probe):
    if provider.lock.locked():
        raise HTTPException(409, "A model request is already in progress")
    try:
        run_agent(AGENTS[body.agent_name], ReviewData())
        return {"ok": True, **get_one(body.agent_name)}
    except provider.ProviderError:
        return {"ok": False, **get_one(body.agent_name)}


@router.post("/model/test", deprecated=True)
def legacy_test():
    return test_model(Probe(agent_name="report"))
