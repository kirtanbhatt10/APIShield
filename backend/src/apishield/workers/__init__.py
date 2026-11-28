"""Background scan execution.

* ``local`` (default): a bounded thread pool inside the API process. Each scan gets its own
  thread and event loop, so FastAPI handlers are never blocked. No Redis needed.
* ``redis``: scans are pushed to a Redis list and executed by ``apishield worker`` processes.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import UTC, datetime

from apishield.core.config import get_settings
from apishield.core.database import session_scope
from apishield.models import Scan
from apishield.models.enums import ScanStatus

log = logging.getLogger("apishield.worker")
QUEUE_KEY = "apishield:scans"


class LocalWorker:
    def __init__(self, max_workers: int = 2) -> None:
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="scan")
        self._events: dict[str, threading.Event] = {}
        self._futures: dict[str, Future[None]] = {}

    def submit(self, scan_id: str) -> None:
        from apishield.services.scans import execute_scan

        event = threading.Event()
        self._events[scan_id] = event
        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            if scan:
                scan.status = ScanStatus.QUEUED.value
                scan.queued_at = datetime.now(UTC)

        def run() -> None:
            try:
                execute_scan(scan_id, event)
            except Exception:  # pragma: no cover - logged, scan marked failed by service
                log.exception("Scan %s crashed", scan_id)
            finally:
                self._events.pop(scan_id, None)
                self._futures.pop(scan_id, None)

        self._futures[scan_id] = self._pool.submit(run)

    def cancel(self, scan_id: str) -> None:
        if scan_id in self._events:
            self._events[scan_id].set()

    def wait(self, scan_id: str, timeout: float | None = None) -> None:
        fut = self._futures.get(scan_id)
        if fut is not None:
            fut.result(timeout=timeout)

    def shutdown(self) -> None:
        for e in self._events.values():
            e.set()
        self._pool.shutdown(wait=True, cancel_futures=True)


class RedisQueue:
    def __init__(self, url: str) -> None:
        import redis

        self._r = redis.Redis.from_url(url)

    def submit(self, scan_id: str) -> None:
        with session_scope() as db:
            scan = db.get(Scan, scan_id)
            if scan:
                scan.status = ScanStatus.QUEUED.value
                scan.queued_at = datetime.now(UTC)
        self._r.lpush(QUEUE_KEY, scan_id)

    def cancel(self, scan_id: str) -> None:
        pass  # workers poll Scan.cancel_requested

    def wait(self, scan_id: str, timeout: float | None = None) -> None:
        pass

    def shutdown(self) -> None:
        self._r.close()


def run_redis_worker(stop: threading.Event | None = None) -> None:  # pragma: no cover
    """Blocking loop used by ``apishield worker``."""
    import redis

    from apishield.services.scans import execute_scan

    r = redis.Redis.from_url(get_settings().redis_url)
    stop = stop or threading.Event()
    log.info("Worker listening on %s", QUEUE_KEY)
    while not stop.is_set():
        item = r.brpop([QUEUE_KEY], timeout=2)
        if item:
            scan_id = item[1].decode()
            log.info("Executing scan %s", scan_id)
            execute_scan(scan_id)


_worker: LocalWorker | RedisQueue | None = None


def get_worker() -> LocalWorker | RedisQueue:
    global _worker
    if _worker is None:
        s = get_settings()
        _worker = RedisQueue(s.redis_url) if s.worker_mode == "redis" else LocalWorker()
    return _worker


def reset_worker() -> None:
    global _worker
    if _worker is not None:
        _worker.shutdown()
    _worker = None
