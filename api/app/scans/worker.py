"""Background scan workers.

Scans queue in Postgres. Workers claim one with FOR UPDATE SKIP LOCKED, so several
web instances (or a separate `python -m app.scans.worker`) can share the queue.
"""

import logging
import threading
import time

from sqlalchemy import text

from app.autofix import jobs as fix_jobs
from app.config import get_settings
from app.db import session_for
from app.scans.service import run_scan

log = logging.getLogger("shipgate.worker")


def claim_and_run_one() -> bool:
    with session_for(None) as db:
        row = db.execute(text("SELECT * FROM sg.claim_next_scan()")).first()
    if row is None or row.scan_id is None:
        return False
    run_scan(row.scan_id, row.actor)
    return True


def _loop(stop: threading.Event, worker_no: int) -> None:
    settings = get_settings()
    last_requeue = 0.0
    while not stop.is_set():
        try:
            if worker_no == 0 and time.monotonic() - last_requeue > 60:
                with session_for(None) as db:
                    db.execute(
                        text("SELECT sg.requeue_stale_scans(:m)"),
                        {"m": settings.scan_timeout_minutes},
                    )
                fix_jobs.requeue_stale()
                last_requeue = time.monotonic()
            # Scans first: a person is waiting for the report. Fixes fill the gaps.
            if not claim_and_run_one() and not fix_jobs.claim_and_run_one():
                stop.wait(2.0)
        except Exception:
            log.exception("worker loop error")
            stop.wait(5.0)


class WorkerPool:
    def __init__(self, threads: int) -> None:
        self.stop = threading.Event()
        self.threads = [
            threading.Thread(
                target=_loop, args=(self.stop, i), daemon=True, name=f"scan-worker-{i}"
            )
            for i in range(threads)
        ]

    def start(self) -> None:
        for t in self.threads:
            t.start()

    def shutdown(self) -> None:
        self.stop.set()
        for t in self.threads:
            t.join(timeout=5)


if __name__ == "__main__":  # standalone worker process
    logging.basicConfig(level=logging.INFO)
    pool = WorkerPool(get_settings().worker_threads)
    pool.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pool.shutdown()
