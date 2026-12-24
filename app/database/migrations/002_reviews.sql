UPDATE jobs SET status='failed',error='Legacy work retired at v2 upgrade',finished_at=CURRENT_TIMESTAMP
WHERE status IN ('queued','running','awaiting_approval');
CREATE TABLE evidence (
 id TEXT PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id), content TEXT NOT NULL
);
CREATE INDEX evidence_by_job ON evidence(job_id);
CREATE TRIGGER protect_evidence BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'Evidence is immutable'); END;
CREATE TRIGGER retain_evidence BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'Evidence is immutable'); END;
CREATE TABLE stage_runs (
 job_id TEXT REFERENCES jobs(id), agent TEXT, started_at TEXT, finished_at TEXT,
 status TEXT, model TEXT, output TEXT, error TEXT, PRIMARY KEY(job_id,agent)
);
CREATE TABLE approvals(job_id TEXT PRIMARY KEY REFERENCES jobs(id), approved_at TEXT, actor TEXT);
