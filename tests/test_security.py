import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(
    "hostname,ok",
    [("api.example.com", True), ("bad host", False), ("a.com;id", False), ("localhost", False)],
)
def test_tunnel_config_validation(tmp_path, hostname, ok):
    out = tmp_path / "config.yml"
    result = subprocess.run(
        [
            "bash",
            str(ROOT / "scripts/configure_named_tunnel.sh"),
            "--render",
            "11111111-2222-3333-4444-555555555555",
            hostname,
            str(out),
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "API_PORT": "8000"},
    )
    assert (result.returncode == 0) is ok, result.stderr
    if ok:
        text = out.read_text()
        assert "http://127.0.0.1:8000" in text and "http_status:404" in text and hostname in text
