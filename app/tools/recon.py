"""Passive DNS inventory plus opt-in, allowlisted, bounded reconnaissance."""

import ipaddress
import json
import xml.etree.ElementTree as ET
from pathlib import Path

from app.config import get_settings
from app.security.scope import verify_pinned_resolution
from app.tools.runner import run_fixed
from app.tools.http_probe import get_headers, http_url

ROOT = Path(__file__).resolve().parents[2]
WORDLIST = ROOT / "app" / "tools" / "wordlists" / "common.txt"


def _dns_record(host, addresses):
    return {"host": host, "addresses": addresses, "note": "DNS answers observed during target authorization"}


def _nmap_services(xml_text):
    found = []
    try:
        root = ET.fromstring(xml_text)
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            service = port.find("service")
            found.append({
                "protocol": port.attrib.get("protocol", "tcp"),
                "port": int(port.attrib.get("portid", "0")),
                "service": service.attrib.get("name", "unknown") if service is not None else "unknown",
                "product": service.attrib.get("product", "") if service is not None else "",
                "version": service.attrib.get("version", "") if service is not None else "",
            })
    except (ET.ParseError, ValueError):
        return []
    return found


def _httpx_json(stdout):
    rows = []
    for line in stdout.splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def collect(host: str, pinned_ips: list[str], active: bool, demo: bool = False, cancel_check=None):
    if demo:
        return [{"source_agent": "recon", "tool": "demo", "evidence_type": "synthetic", "summary": "Synthetic demonstration inventory", "data": json.dumps({"host": host, "addresses": ["192.0.2.10"], "ports": []})}], [{"type": "host", "value": host, "details": {"demo": True}}]

    cancel_check = cancel_check or (lambda: False)
    evidence = []
    assets = [{"type": "hostname", "value": host, "details": {"resolved_ips": pinned_ips}}]
    dns = _dns_record(host, pinned_ips)
    evidence.append({"source_agent": "recon", "tool": "system-resolver", "evidence_type": "dns", "summary": f"Resolved {host} to {len(pinned_ips)} address(es)", "data": json.dumps(dns, sort_keys=True)})
    for record_type in ("MX", "NS", "TXT", "CAA"):
        if cancel_check():
            return evidence, assets
        dig = run_fixed("dig", ["+time=2", "+tries=1", "+short", host, record_type], timeout=5, cancel_check=cancel_check)
        if dig.available:
            evidence.append({"source_agent": "recon", "tool": "dig", "evidence_type": "dns_records", "summary": f"DNS {record_type} records for {host}", "data": json.dumps({"record_type": record_type, "records": dig.stdout.splitlines()[:30], "exit_code": dig.exit_code, "cancelled": dig.cancelled}, sort_keys=True)})
        if dig.cancelled:
            return evidence, assets

    if not active:
        evidence.append({"source_agent": "recon", "tool": "policy", "evidence_type": "scan_status", "summary": "Active reconnaissance disabled", "data": "Only DNS resolution was performed. Enable ACTIVE_SCANNING_ENABLED and request active_scan=true for bounded scanner execution."})
        return evidence, assets

    from app.database import models
    from app.security import scope
    approved = next((t for t in models.list_targets() if t["host"] == host), None)
    if approved and approved.get("allow_subdomains") and not cancel_check():
        subfinder = run_fixed("subfinder", ["-d", host, "-silent", "-timeout", "10", "-max-time", "1"], timeout=75, cancel_check=cancel_check)
        subdomains = []
        for candidate in subfinder.stdout.splitlines()[:100]:
            try:
                candidate = scope.target_entry(candidate)
                if candidate.endswith("." + host) and candidate not in subdomains:
                    # Validate scope and DNS, but do not scan discovered names automatically.
                    ips = scope.resolve_authorized(candidate, demo=False)
                    subdomains.append(candidate)
                    assets.append({"type": "subdomain", "value": candidate, "details": {"resolved_ips": ips}})
            except scope.ScopeError:
                continue
        evidence.append({"source_agent": "recon", "tool": "subfinder", "evidence_type": "subdomain_enumeration", "summary": f"Passive subdomain enumeration for {host}", "data": json.dumps({"available": subfinder.available, "exit_code": subfinder.exit_code, "timed_out": subfinder.timed_out, "cancelled": subfinder.cancelled, "subdomains": subdomains}, sort_keys=True)})
        if subfinder.cancelled:
            return evidence, assets

    services_all = []
    for ip in pinned_ips[:10]:
        if cancel_check():
            break
        verify_pinned_resolution(host, pinned_ips, demo=False)
        ip_flag = ["-6"] if ipaddress.ip_address(ip).version == 6 else []
        nmap = run_fixed("nmap", [*ip_flag, "-n", "-sT", "-sV", "--top-ports", "100", "--version-light", "-T2", "--max-retries", "1", "--host-timeout", "180s", "--script=safe", "-oX", "-", ip], timeout=min(240, get_settings().max_scan_seconds), cancel_check=cancel_check)
        parsed = _nmap_services(nmap.stdout) if nmap.available else []
        services_all.extend([{**s, "address": ip} for s in parsed])
        nmap_data = {"available": nmap.available, "exit_code": nmap.exit_code, "timed_out": nmap.timed_out, "truncated": nmap.truncated, "services": parsed, "stderr": nmap.stderr[:2000]}
        nmap_data["cancelled"] = nmap.cancelled
        evidence.append({"source_agent": "recon", "tool": "nmap", "evidence_type": "port_scan", "summary": f"Nmap safe-profile result for {ip}: {len(parsed)} open service(s)", "data": json.dumps(nmap_data, sort_keys=True)})
        if nmap.cancelled or cancel_check():
            break

        if any(s["port"] == 80 for s in parsed):
            verify_pinned_resolution(host, pinned_ips, demo=False)
            headers = get_headers(ip, host)
            evidence.append({"source_agent": "recon", "tool": "http-probe", "evidence_type": "http_headers", "summary": f"HTTP response metadata for {host} via {ip}", "data": json.dumps({"address": ip, "host": host, **headers}, sort_keys=True)})

        if cancel_check():
            break
        verify_pinned_resolution(host, pinned_ips, demo=False)
        whatweb = run_fixed("whatweb", ["--aggression=1", "--no-errors", "--colour=never", "--follow-redirect=never", "--header", f"Host: {host}", http_url(ip)], timeout=min(90, get_settings().max_scan_seconds), cancel_check=cancel_check)
        evidence.append({"source_agent": "recon", "tool": "whatweb", "evidence_type": "technology_fingerprint", "summary": f"WhatWeb technology fingerprint for {ip}", "data": json.dumps({"available": whatweb.available, "exit_code": whatweb.exit_code, "timed_out": whatweb.timed_out, "cancelled": whatweb.cancelled, "output": whatweb.stdout[:12000], "stderr": whatweb.stderr[:2000]}, sort_keys=True)})
        if whatweb.cancelled or cancel_check():
            break

        if WORDLIST.is_file():
            verify_pinned_resolution(host, pinned_ips, demo=False)
            ffuf = run_fixed("ffuf", ["-w", str(WORDLIST), "-u", http_url(ip, "/FUZZ"), "-H", f"Host: {host}", "-t", "5", "-rate", str(get_settings().scan_rate), "-timeout", "5", "-maxtime", "60", "-noninteractive", "-of", "json", "-o", "-"], timeout=min(90, get_settings().max_scan_seconds), cancel_check=cancel_check)
            evidence.append({"source_agent": "recon", "tool": "ffuf", "evidence_type": "content_discovery", "summary": f"FFUF bounded common-path discovery for {ip}", "data": json.dumps({"available": ffuf.available, "exit_code": ffuf.exit_code, "timed_out": ffuf.timed_out, "cancelled": ffuf.cancelled, "output": ffuf.stdout[:20000], "stderr": ffuf.stderr[:2000]}, sort_keys=True)})
            if ffuf.cancelled or cancel_check():
                break

        verify_pinned_resolution(host, pinned_ips, demo=False)
        httpx = run_fixed("httpx", ["-silent", "-json", "-status-code", "-title", "-tech-detect", "-server", "-timeout", "5", "-retries", "1", "-rate-limit", str(get_settings().scan_rate), "-u", http_url(ip), "-H", f"Host: {host}"], timeout=min(60, get_settings().max_scan_seconds), cancel_check=cancel_check)
        evidence.append({"source_agent": "recon", "tool": "httpx", "evidence_type": "http_probe", "summary": f"HTTPX bounded HTTP probe for {ip}", "data": json.dumps({"available": httpx.available, "exit_code": httpx.exit_code, "timed_out": httpx.timed_out, "cancelled": httpx.cancelled, "results": _httpx_json(httpx.stdout), "stderr": httpx.stderr[:2000]}, sort_keys=True)})
        if httpx.cancelled:
            break

    for service in services_all:
        assets.append({"type": "service", "value": f"{service['address']}:{service['port']}/{service['protocol']}", "details": service})
    return evidence, assets
