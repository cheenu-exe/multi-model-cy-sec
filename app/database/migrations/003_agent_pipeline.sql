DROP TRIGGER IF EXISTS protect_evidence;
DROP TRIGGER IF EXISTS retain_evidence;
ALTER TABLE evidence ADD COLUMN sha256 TEXT NOT NULL DEFAULT '';
CREATE TABLE model_usage (
  id INTEGER PRIMARY KEY,
  job_id TEXT REFERENCES jobs(id),
  agent TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  input_tokens INTEGER,
  output_tokens INTEGER,
  duration_ms INTEGER,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX model_usage_job ON model_usage(job_id);
CREATE INDEX evidence_job_timestamp ON evidence(job_id);
