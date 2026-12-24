"""One background thread: jobs run strictly one at a time, with SQLite as the queue."""

import threading

from app.database import models
from app.security.audit import logger


class JobWorker:
    def __init__(self):
        self._wake, self._stop, self._thread = threading.Event(), threading.Event(), None

    def start(self):
        self._stop.clear()
        if count := models.fail_interrupted_jobs():
            logger.warning("Marked %d interrupted job(s) as failed", count)
        self._thread = threading.Thread(target=self._loop, name="job-worker", daemon=True)
        self._thread.start()

    def stop(self):
        if not self._thread:
            return
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=5)
            self._thread = None

    def wake(self):
        self._wake.set()

    def run_pending(self):
        from app.orchestrator.workflow import execute

        while not self._stop.is_set() and (job := models.claim_next_job()):
            execute(job)

    def _loop(self):
        while not self._stop.is_set():
            try:
                self.run_pending()
            except Exception:
                logger.exception("Worker error")
            self._wake.wait(5)
            self._wake.clear()


worker = JobWorker()
