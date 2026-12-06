"""Operational guardrails for the local storage and HTTP worker.

Admission never deletes data. Explicit archived retention is isolated in retention.py.
These are logical limits, not a filesystem reservation.
"""
import shutil
import threading
import time
from pathlib import Path

DEFAULT_MAX_STORED_EVENTS = 1_000_000
DEFAULT_MAX_EVENT_BYTES = 8 * 1024**3
DEFAULT_MIN_FREE_BYTES = 64 * 1024 * 1024
MIB = 1024 * 1024


class Capacity:
    def __init__(self, path=None, *, max_stored_events=DEFAULT_MAX_STORED_EVENTS,
                 min_free_bytes=DEFAULT_MIN_FREE_BYTES, max_event_bytes=DEFAULT_MAX_EVENT_BYTES):
        if type(max_stored_events) is not int or not 1 <= max_stored_events <= 100_000_000:
            raise ValueError('max-stored-events: 1–100000000')
        if type(min_free_bytes) is not int or min_free_bytes < MIB:
            raise ValueError('min-free-bytes: минимум 1 МиБ')
        if type(max_event_bytes) is not int or not MIB <= max_event_bytes <= 1024**5:
            raise ValueError('max-event-bytes: минимум 1 МиБ, максимум 1 ПиБ')
        self.max_event_bytes = max_event_bytes
        self.max_stored_events = max_stored_events
        self.min_free_bytes = min_free_bytes
        self.directory = Path(path).resolve().parent if path is not None else None

    def disk_state(self):
        if self.directory is None:
            return 'not_applicable'  # Remote PostgreSQL disk is monitored by its operator.
        try:
            return 'ok' if shutil.disk_usage(self.directory).free >= self.min_free_bytes else 'low'
        except OSError:
            return 'unknown'

    def require_write_space(self):
        from .core import require
        require(self.disk_state() in ('ok', 'not_applicable'), 'storage_pressure',
                'Недостаточно свободного места для записи; освободите или расширьте хранилище', 503)

    def require_event_capacity(self, db, tenant):
        from .core import require
        # Called inside the same serialized writer transaction AFTER provisional inserts.
        # All states (including processed and DLQ) count; duplicate-only batches skip it.
        usage = self.usage(db,tenant)
        require(usage['events'] <= self.max_stored_events and usage['event_bytes'] <= self.max_event_bytes,
                'storage_capacity', 'Лимит количества или байтов событий исчерпан; история не удалена', 429)

    @staticmethod
    def usage(db,tenant):
        row=db.execute('SELECT events,event_bytes FROM retention_usage WHERE tenant=?',(tenant,)).fetchone()
        return dict(row) if row else {'events':0,'event_bytes':0}


class WorkerMonitor:
    """Process-local heartbeat, including successful idle cycles; monotonic clock."""
    def __init__(self, max_age=60):
        self.max_age = max_age
        self.lock = threading.Lock()
        self.last_success = None
        self.failed = False

    def success(self):
        with self.lock:
            self.last_success = time.monotonic()
            self.failed = False

    def failure(self):
        with self.lock:
            first = not self.failed
            self.failed = True
            return first

    def state(self):
        with self.lock:
            if self.failed:
                return 'error'
            if self.last_success is None:
                return 'starting'
            return 'ok' if time.monotonic()-self.last_success <= self.max_age else 'stalled'
