import os
import time
import shutil

import httpx
import psutil
from fastapi import APIRouter

from app.config import ROLES, get_settings
from app.database import models
from app.database.database import connect
from app.models import provider

router = APIRouter(prefix="/system", tags=["system"])
STARTED = time.time()


def tunnel_status() -> dict:
    for mode, port, filename in [
        ("quick", 20242, "tunnel_url.txt"),
        ("named", 20241, "named_tunnel_url.txt"),
    ]:
        path = get_settings().data_dir / filename
        if not path.is_file():
            continue
        try:
            if (
                httpx.get(f"http://127.0.0.1:{port}/ready", timeout=0.6, trust_env=False).status_code
                == 200
            ):
                return {
                    "mode": mode,
                    "edge_ready": True,
                    "public_url": path.read_text().strip(),
                    "public_reachability": "not rechecked",
                }
        except (OSError, httpx.HTTPError):
            pass
    return {"edge_ready": False, "public_url": None}


@router.get("/status")
def status():
    s, counts = get_settings(), models.job_counts()
    return {
        "demo": s.demo,
        "active_scanning": s.active_scanning_enabled,
        "uptime_seconds": int(time.time() - STARTED),
        "jobs": {
            "active": counts.get("running", 0),
            "queued": counts.get("queued", 0),
            "awaiting_approval": counts.get("awaiting_approval", 0),
            "completed": counts.get("completed", 0),
            "failed": counts.get("failed", 0),
        },
        "models": [provider.status(n) for n in ROLES],
        "tools": {name: bool(shutil.which(name)) for name in ("nmap", "whatweb", "ffuf", "nikto", "dig", "httpx", "subfinder")},
        "tunnel": tunnel_status(),
    }


@router.get("/resources")
def resources():
    with connect() as c:
        roles = {n: "idle" for n in ROLES}
        for r in c.execute("SELECT agent FROM stage_runs WHERE status='running'"):
            roles[r[0]] = "running"
    memory, disk = psutil.virtual_memory(), psutil.disk_usage(str(get_settings().data_dir))
    return {
        **status(),
        "agents": roles,
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "memory": {
            "total_mb": memory.total >> 20,
            "available_mb": memory.available >> 20,
            "percent": memory.percent,
        },
        "disk": {"total_gb": disk.total >> 30, "free_gb": disk.free >> 30, "percent": disk.percent},
        "process_rss_mb": psutil.Process(os.getpid()).memory_info().rss >> 20,
        "uptime_seconds": int(time.time() - STARTED),
    }
