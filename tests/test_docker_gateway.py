import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_registrar():
    spec = importlib.util.spec_from_file_location("pars_gateway_registrar", ROOT / "gateway" / "registrar.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_registrar_accepts_only_quick_tunnel_hostname():
    registrar = load_registrar()
    assert registrar.URL_RE.fullmatch("https://abc-123.trycloudflare.com")
    assert not registrar.URL_RE.fullmatch("https://example.com")
    assert not registrar.URL_RE.fullmatch("http://abc.trycloudflare.com")
    assert not registrar.URL_RE.fullmatch("https://abc.trycloudflare.com.attacker.invalid")


def test_compose_keeps_api_loopback_only_and_persistent():
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    api = compose["services"]["api"]
    assert api["ports"] == ["127.0.0.1:8000:8000"]
    assert "pars_data:/srv/pars/data" in api["volumes"]
    assert compose["services"]["cloudflared"]["depends_on"]["api"]["condition"] == "service_healthy"
    assert compose["services"]["registrar"]["environment"]["REFRESH_SECONDS"] == "600"
