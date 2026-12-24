"""Register the current Quick Tunnel URL with the PARS Cloudflare Worker."""
import json
import os
import re
import time
import urllib.error
import urllib.request

LOG = os.getenv("TUNNEL_LOG", "/tunnel/cloudflared.log")
REGISTER_URL = os.getenv("REGISTER_URL", "").strip()
SECRET = os.getenv("REGISTER_SECRET", "").strip()
REFRESH = max(15, int(os.getenv("REFRESH_SECONDS", "600")))
URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.I)


def current_url():
    try:
        with open(LOG, "r", encoding="utf-8", errors="ignore") as stream:
            content = stream.read()[-200_000:]
        matches = URL_RE.findall(content)
        return matches[-1].rstrip(".,") if matches else ""
    except OSError:
        return ""


def register(url):
    body = json.dumps({"url": url}).encode()
    request = urllib.request.Request(
        REGISTER_URL,
        data=body,
        headers={"Content-Type": "application/json", "X-PARS-Registration-Key": SECRET},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return response.status == 200


def main():
    if not REGISTER_URL or not SECRET:
        print("PARS gateway registration is not configured; tunnel will still run but no stable gateway will be updated.", flush=True)
    last_url = ""
    while True:
        url = current_url()
        if url and REGISTER_URL and SECRET:
            try:
                if register(url):
                    if url != last_url:
                        print(f"Registered current Quick Tunnel with gateway: {url}", flush=True)
                    last_url = url
            except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                print(f"Gateway registration failed; will retry: {type(exc).__name__}", flush=True)
        time.sleep(REFRESH)


if __name__ == "__main__":
    main()
