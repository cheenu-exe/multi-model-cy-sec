"""Exact allowlisting and DNS pinning. Case labels are never treated as network targets."""

import ipaddress
import socket
import re

from app.database import models


class ScopeError(ValueError):
    pass


_ALLOWED_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",  # explicitly scoped overlay/shared address space
        "fc00::/7",
    )
)


def target_entry(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 253:
        raise ScopeError("Target must be a hostname or IP address")
    value = value.strip().lower().rstrip(".")
    if any(c in value for c in "/\\@?#*;|\n\r\t") or "://" in value:
        raise ScopeError("Use a hostname or IP only; URLs, wildcards and paths are not accepted")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        ascii_name = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScopeError("Invalid hostname") from None
    if len(ascii_name) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", ascii_name):
        raise ScopeError("Invalid hostname")
    if "." not in ascii_name or ascii_name in ("localhost", "localhost.localdomain"):
        raise ScopeError("Use a fully-qualified hostname or an explicit IP address")
    return ascii_name


def _matches_allowlist(host: str):
    targets = models.list_targets()
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None
    exact = [t for t in targets if t["host"] == host]
    if exact:
        return exact
    if addr:
        matches = []
        for t in targets:
            if t["cidr"]:
                try:
                    if addr in ipaddress.ip_network(t["cidr"], strict=False):
                        matches.append(t)
                except ValueError:
                    continue
        return matches
    matches = []
    for t in targets:
        if t["allow_subdomains"] and host.endswith("." + t["host"]):
            matches.append(t)
    return matches


def authorize(host: str, demo: bool = False):
    normalized = target_entry(host)
    if demo and normalized == "demo.invalid":
        return normalized
    if demo:
        raise ScopeError("Demo mode only accepts demo.invalid")
    if not _matches_allowlist(normalized):
        raise ScopeError("Target is not in the locally approved target allowlist")
    return normalized


def _matching_networks(host: str):
    networks = []
    for item in _matches_allowlist(host):
        if not item.get("cidr"):
            continue
        try:
            networks.append(ipaddress.ip_network(item["cidr"], strict=False))
        except ValueError:
            continue
    return networks


def resolve_authorized(host: str, demo: bool = False) -> list[str]:
    """Resolve once and enforce the matched target's exact CIDR boundaries."""
    host = authorize(host, demo)
    if demo:
        return []
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addresses = sorted({ipaddress.ip_address(row[4][0]) for row in answers}, key=lambda x: (x.version, int(x)))
        except socket.gaierror:
            raise ScopeError("Target did not resolve; no network request was sent") from None
    if not addresses:
        raise ScopeError("Target has no A or AAAA records")

    networks = _matching_networks(host)
    allowed = []
    for ip in addresses:
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ScopeError("Loopback, link-local, multicast, reserved and unspecified addresses are blocked")
        in_target_cidr = any(ip.version == net.version and ip in net for net in networks)
        if networks and not in_target_cidr:
            raise ScopeError("Resolved address is outside this target's explicitly approved CIDR")
        private_or_overlay = any(ip.version == net.version and ip in net for net in _ALLOWED_PRIVATE_NETWORKS)
        if ip.is_global or (in_target_cidr and private_or_overlay):
            allowed.append(str(ip))
        else:
            raise ScopeError("DNS resolved to a private or special-use address outside an explicit approved private/overlay CIDR")
    return allowed


def verify_pinned_resolution(host: str, pinned: list[str], demo: bool = False):
    current = resolve_authorized(host, demo)
    if set(current) != set(pinned):
        raise ScopeError("DNS answer changed after scope validation; possible DNS rebinding. Request aborted.")
    return current
