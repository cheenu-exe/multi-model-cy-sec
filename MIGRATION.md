# Database Migration Guide

PARS uses SQLite with numbered SQL migrations and `PRAGMA user_version`. Migration is additive; the installer does not remove or overwrite the existing database.

## Evidence Review v2 database

The available Evidence Review v2 schema is version 2. On startup, PARS v3 applies migration `003_agent_pipeline.sql`:

1. Temporarily drops the v2 evidence immutability triggers.
2. Adds a `sha256` column to evidence.
3. Backfills SHA-256 over each existing canonical stored evidence payload.
4. Adds `model_usage` and indexes.
5. Recreates evidence update/delete protection.

Jobs already marked failed by the v2 `002_reviews.sql` migration remain failed. Findings, reports, evidence content, approved targets and execution history are retained. The agent registry is refreshed to the four canonical roles; the old `inventory`, `priority` and `review` registry labels are removed because they are not assessment history.

## Backup before upgrade

Stop PARS and create a consistent SQLite backup:

```bash
./scripts/stop.sh
./scripts/backup.sh
```

Or use SQLite's online backup API from Python while the server is stopped. Keep the backup outside the project folder and do not expose it through the API.

Run the installer. It preserves the existing `.env` and `data/pars.db`. On first start, schema migrations run automatically. Check:

```bash
.venv/bin/python -m app.cli init-db
```

The current schema version is 3. The migration preserves the original v2 evidence payload and adds a SHA-256 digest over each stored payload; legacy evidence receives compatibility defaults when read. When a v2 completed assessment is used as source context for an individual agent run, the v2 role labels (`inventory`, `priority`, `review`) are mapped to (`recon`, `vapt`, `pentest`), missing evidence metadata is defaulted, and copied evidence/findings are registered under the new job so the original assessment is not modified.

## Incompatible databases

If `init_db()` detects an unknown schema layout or a future `user_version`, it stops instead of guessing or dropping tables. Keep the original file untouched. Export the required entities to a separate database using an explicit migration script and verify every row count and evidence hash before switching.

## Original PARS archive caveat

The request referenced an earlier `PARS-personal-ai-red-team-server.zip`, but that archive was not included with the upload available for this build. There is therefore no verified migration or code-level comparison against that missing archive. The current project restores the four roles required by the provided specification using the uploaded Evidence Review v2 repository as its implementation base.
