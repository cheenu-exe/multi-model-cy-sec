"""Single-request HTTP metadata probe. Does not follow redirects or retain response bodies."""

import hashlib
import http.client
import ipaddress


def http_url(ip: str, path: str = "/") -> str:
    """Build an HTTP URL from a pinned IP literal, including valid IPv6 brackets."""
    address = ipaddress.ip_address(ip)
    authority = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"http://{authority}{path}"


def get_headers(ip: str, host_header: str, path: str = "/", timeout: int = 5):
    conn = None
    try:
        conn = http.client.HTTPConnection(ip, timeout=timeout)
        conn.request("GET", path, headers={"Host": host_header, "User-Agent": "PARS-Authorized-Assessment/1.0", "Accept": "*/*", "Connection": "close"})
        response = conn.getresponse()
        raw = response.read(4096)
        headers = {k.lower(): v[:1000] for k, v in response.getheaders()}
        return {"ok": True, "status": response.status, "reason": response.reason[:200], "headers": headers, "body_bytes_sampled": len(raw), "body_sample_sha256": hashlib.sha256(raw).hexdigest(), "redirect_not_followed": bool(300 <= response.status < 400)}
    except (OSError, http.client.HTTPException, TimeoutError) as exc:
        return {"ok": False, "error": type(exc).__name__}
    finally:
        if conn:
            conn.close()
