CREATE TABLE jobs (
  id TEXT PRIMARY KEY, target TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
  stage TEXT, options TEXT NOT NULL DEFAULT '{}', approved INTEGER NOT NULL DEFAULT 0,
  cancel_requested INTEGER NOT NULL DEFAULT 0, demo INTEGER NOT NULL DEFAULT 0,
  error TEXT, result TEXT, created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT
);
-- Prevent the same work being queued twice.
CREATE UNIQUE INDEX jobs_active ON jobs(target, kind)
  WHERE status IN ('queued','running','awaiting_approval');
CREATE TABLE agents (name TEXT PRIMARY KEY, role TEXT, description TEXT, tools TEXT);
CREATE TABLE findings (
  id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id), fingerprint TEXT NOT NULL,
  severity TEXT NOT NULL, status TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL,
  UNIQUE(job_id, fingerprint)
);
CREATE TABLE assets (
  id INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id), type TEXT NOT NULL,
  value TEXT NOT NULL, details TEXT, UNIQUE(job_id, type, value)
);
CREATE TABLE reports (
  id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id), demo INTEGER NOT NULL,
  content TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE execution_logs (
  id INTEGER PRIMARY KEY, job_id TEXT, ts TEXT NOT NULL, actor TEXT NOT NULL,
  event TEXT NOT NULL, detail TEXT
);
CREATE INDEX execution_logs_job ON execution_logs(job_id);
CREATE TABLE approved_targets (
  host TEXT PRIMARY KEY, cidr TEXT, allow_subdomains INTEGER NOT NULL DEFAULT 0,
  note TEXT, created_at TEXT NOT NULL
);
