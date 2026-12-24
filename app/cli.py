"""Local administration. Targets can only be approved here, never over the API,
so a leaked API key cannot widen the scope."""

import argparse
import importlib.util
import secrets
import sys

import httpx

from app.config import get_settings
from app.database import models
from app.database.database import init_db
from app.security import scope
from app.security.audit import audit, setup_logging


def banner():
    from app.api.system import tunnel_status
    from app.models import provider

    s = get_settings()
    local = "127.0.0.1" if s.api_host == "0.0.0.0" else s.api_host
    base = f"http://{local}:{s.api_port}"
    try:
        running = httpx.get(f"{base}/health", timeout=3, trust_env=False).status_code == 200
    except httpx.HTTPError:
        running = False
    mark = lambda ok, text: print(f"[{'OK' if ok else '!!'}] {text}")
    line = "=" * 40
    print(f"{line}\n       PARS · PERSONAL AI RED TEAM SERVER\n{line}\n")
    try:
        is_debian = "ID=debian" in open("/etc/os-release").read().splitlines()
    except OSError:
        is_debian = False
    mark(is_debian, "Debian environment detected" if is_debian else "Not a Debian environment")
    mark(True, "Python environment ready")
    mark(running, "FastAPI initialized" if running else "FastAPI not responding")
    mark(s.db_path.exists(), "SQLite initialized")
    smolagents_ready = importlib.util.find_spec("smolagents") is not None
    mark(smolagents_ready, "Smolagents available" if smolagents_ready else "Smolagents not installed; run scripts/install.sh")
    for name in s.profiles:
        model = provider.status(name)
        print(f"{name} / {model['model']} / {model['detail']}")
    mark(True, f"Target allowlist: {len(models.list_targets())} approved host(s)")
    tunnel = tunnel_status()
    print(f"\nAPI:\n{base}\n\nDocumentation:\n{base}/docs\n")
    print(
        f"Cloudflare:\n{'Edge ready, verify public URL' if tunnel['public_url'] else 'Not connected'}\n"
    )
    if tunnel["public_url"]:
        print(f"PUBLIC BACKEND URL:\n{tunnel['public_url']}\n")
    print(f"Backend:\n{'RUNNING' if running else 'STOPPED'}\n\n{line}")
    return 0 if running else 1


def main():
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("init-db", "gen-key", "banner", "serve", "check-publication"):
        sub.add_parser(name)
    targets = sub.add_parser("targets").add_subparsers(dest="action", required=True)
    targets.add_parser("list")
    add = targets.add_parser("add")
    add.add_argument("host", help="fully-qualified hostname or IP address")
    add.add_argument("--cidr", default=None, help="explicitly approved private/range scope")
    add.add_argument("--allow-subdomains", action="store_true", help="include subdomains of this hostname")
    add.add_argument("--note", default="")
    targets.add_parser("remove").add_argument("host")
    args = parser.parse_args()

    if args.command == "check-publication":
        s = get_settings()
        if len(s.api_key) < 24 or s.api_host != "127.0.0.1":
            return 1
        url = f"http://127.0.0.1:{s.api_port}/api/v1/jobs?limit=1"
        with httpx.Client(trust_env=False, timeout=4) as client:
            return int(
                client.get(url).status_code != 401
                or client.get(url, headers={"X-API-Key": s.api_key}).status_code != 200
            )
    if args.command == "gen-key":
        print(secrets.token_urlsafe(32))
        return 0
    if args.command == "serve":
        import uvicorn

        s = get_settings()
        # One worker by design: the job queue and rate limiter live in this process.
        uvicorn.run(
            "app.main:app",
            host=s.api_host,
            port=s.api_port,
            workers=1,
            proxy_headers=False,
            server_header=False,
            access_log=False,
            limit_concurrency=20,
        )
        return 0
    setup_logging()
    version = init_db()
    if args.command == "init-db":
        print(f"Database ready (schema version {version})")
        return 0
    if args.command == "banner":
        return banner()
    if args.action == "list":
        for t in models.list_targets():
            print(f"{t['host']:40} cidr={t['cidr'] or '-':22} subdomains={bool(t['allow_subdomains'])} {t['note']}")
        return 0
    if args.action == "remove":
        ok = models.remove_target(args.host.lower())
        audit("target_removed", args.host, actor="cli")
        print("Removed" if ok else "No such target")
        return 0 if ok else 1
    try:
        host = scope.target_entry(args.host)
    except scope.ScopeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    cidr = None
    if args.cidr:
        import ipaddress
        try:
            network = ipaddress.ip_network(args.cidr, strict=False)
            if (network.version == 4 and network.prefixlen < 24) or (network.version == 6 and network.prefixlen < 64):
                raise ValueError("CIDR is broader than the permitted local scope limit")
            cidr = str(network)
        except ValueError as exc:
            print(f"Error: invalid or overly broad CIDR: {exc}", file=sys.stderr)
            return 1
    models.add_target(host, cidr=cidr, allow_subdomains=args.allow_subdomains, note=args.note)
    audit("target_added", f"{host}; cidr={cidr or '-'}; subdomains={args.allow_subdomains}", actor="cli")
    print(f"Registered target: {host}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
