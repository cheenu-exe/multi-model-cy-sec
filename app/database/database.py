"""SQLite connection handling and migrations (tracked with PRAGMA user_version)."""

import hashlib
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app.config import get_settings

MIGRATIONS = Path(__file__).parent / "migrations"


@contextmanager
def connect():
    conn = sqlite3.connect(get_settings().db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        with conn:  # commit on success, rollback on error
            yield conn
    finally:
        conn.close()


def init_db() -> int:
    """Create or upgrade the database. Existing data is never dropped."""
    path = get_settings().db_path
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    with connect() as conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required = {
            "jobs": {"kind", "options", "result", "cancel_requested"},
            "reports": {"content"},
            "findings": {"data", "fingerprint"},
        }
        if version >= 2:
            required["evidence"] = {"content"}
        if (
            version > 3
            or (version == 0 and tables)
            or (
                version
                and any(
                    not cols.issubset({r[1] for r in conn.execute(f"PRAGMA table_info({table})")})
                    for table, cols in required.items()
                )
            )
        ):
            raise RuntimeError("Incompatible PARS database. Keep it separate and see MIGRATION.md.")
        conn.execute("PRAGMA journal_mode=WAL")
        for script in sorted(MIGRATIONS.glob("*.sql")):
            number = int(script.name.split("_")[0])
            if number > version:
                conn.executescript(
                    f"BEGIN;\n{script.read_text()}\nPRAGMA user_version={number};\nCOMMIT;"
                )
                version = number
        # Backfill legacy evidence hashes before immutable triggers are restored.
        if version >= 3:
            for row in conn.execute("SELECT id,content,sha256 FROM evidence WHERE sha256='' OR sha256 IS NULL"):
                digest = hashlib.sha256(row["content"].encode("utf-8")).hexdigest()
                conn.execute("UPDATE evidence SET sha256=? WHERE id=?", (digest, row["id"]))
            conn.execute("CREATE TRIGGER IF NOT EXISTS protect_evidence BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'Evidence is immutable'); END")
            conn.execute("CREATE TRIGGER IF NOT EXISTS retain_evidence BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'Evidence is immutable'); END")
    os.chmod(path, 0o600)
    return version
