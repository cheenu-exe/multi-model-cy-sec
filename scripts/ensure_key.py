"""Only fill a missing or empty key. Keep all other configuration bytes."""

import os
import re
import secrets
import tempfile
from pathlib import Path

from dotenv import dotenv_values


def ensure(path):
    raw = path.read_bytes()
    pattern = rb"(?m)^[ \t]*(?:export[ \t]+)?API_KEY[ \t]*(?:=[^\r\n]*)?(?=\r?$)"
    matches = list(re.finditer(pattern, raw))
    if len(matches) > 1:
        raise SystemExit("Duplicate API_KEY entries. Resolve them in .env.")
    existing = dotenv_values(path, interpolate=False).get("API_KEY")
    if existing:
        if len(existing.strip()) < 24:
            raise SystemExit("Existing API_KEY is too short. Set a long random value.")
        return
    line = b"API_KEY=" + secrets.token_urlsafe(32).encode()
    new = re.sub(pattern, line, raw, count=1) if matches else raw + b"\n" + line + b"\n"
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(new)
    os.replace(f.name, path)


if __name__ == "__main__":
    ensure(Path(".env"))
