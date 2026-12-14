"""Postgres audit sink and usage accounting.

write() never blocks and never touches the network: it puts the event on a bounded queue.
A background thread inserts batches into gw_audit_events and adds the same events to
gw_usage (one row per tenant and UTC month) in the same transaction. When the queue is full
the event is dropped, counted, and an error is logged (rate limited); requests go on.
"""

from __future__ import annotations

import contextlib
import logging
import queue
import threading
import time
from collections import Counter
from datetime import UTC, date, datetime

import psycopg
from psycopg.types.json import Jsonb

from ..audit import AuditEvent

log = logging.getLogger("dpdpgate.store")

BATCH_SIZE = 200
FLUSH_SECONDS = 1.0
MAX_QUEUE = 10_000
_DROP_LOG_EVERY_S = 10.0

TenantMonth = tuple[str, date]

_INSERT = (
    "insert into gw_audit_events (ts, request_id, tenant_id, app_id, protocol, model, stream,"
    " decision, finding_count, findings, response_findings, upstream_status, gateway_ms,"
    " total_ms, error) values (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
)
_USAGE = (
    "insert into gw_usage (tenant_id, month, requests) values (%s, %s, %s)"
    " on conflict (tenant_id, month) do update set requests = gw_usage.requests + excluded.requests"
)


def month_of(ts: datetime) -> date:
    """First day of the UTC month of ts (gw_usage.month). Naive ts is taken as UTC."""
    u = ts.astimezone(UTC) if ts.tzinfo is not None else ts
    return date(u.year, u.month, 1)


class UsageLedger:
    """Requests this process has counted, and how many of them are settled (written to
    gw_usage, or dropped). Quota = gw_usage as last read + counted - settled at that read,
    so a request is neither missed between polls nor counted twice after its flush."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counted: Counter[TenantMonth] = Counter()
        self._settled: Counter[TenantMonth] = Counter()

    def count(self, key: TenantMonth) -> None:
        with self._lock:
            self._counted[key] += 1

    def settle(self, counts: Counter[TenantMonth]) -> None:
        with self._lock:
            self._settled.update(counts)

    def counted(self, key: TenantMonth) -> int:
        with self._lock:
            return self._counted[key]

    def settled_snapshot(self) -> dict[TenantMonth, int]:
        with self._lock:
            return dict(self._settled)


def _row(e: AuditEvent) -> tuple[object, ...]:
    return (
        e.ts,
        e.request_id,
        e.tenant,
        e.app,
        e.protocol,
        e.model,
        e.stream,
        e.decision,
        len(e.findings),
        Jsonb([f.model_dump() for f in e.findings]),
        Jsonb([f.model_dump() for f in e.response_findings]),
        e.upstream_status,
        e.gateway_ms,
        e.total_ms,
        e.error,
    )


class PgAuditSink:
    def __init__(
        self,
        conninfo: str,
        ledger: UsageLedger | None = None,
        *,
        batch_size: int = BATCH_SIZE,
        flush_seconds: float = FLUSH_SECONDS,
        max_queue: int = MAX_QUEUE,
        shutdown_grace: float = 5.0,
        start: bool = True,
    ) -> None:
        self._conninfo = conninfo
        self._ledger = ledger or UsageLedger()
        self._batch_size = batch_size
        self._flush_s = flush_seconds
        self._grace = shutdown_grace  # how long close() keeps retrying an unreachable database
        self._q: queue.Queue[AuditEvent] = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._conn: psycopg.Connection[tuple[object, ...]] | None = None
        self._drop_lock = threading.Lock()
        self._dropped = 0
        self._last_drop_log = 0.0
        self.written = 0  # events committed (for tests and diagnostics)
        self._thread = threading.Thread(target=self._run, name="dpdpgate-audit", daemon=True)
        if start:
            self._thread.start()

    @property
    def dropped(self) -> int:
        return self._dropped

    # ------------------------------------------------------------------ request path

    def write(self, event: AuditEvent) -> None:
        key = (event.tenant, month_of(event.ts))
        self._ledger.count(key)  # before put: the worker may settle it right away
        try:
            self._q.put_nowait(event)
        except queue.Full:
            self._ledger.settle(Counter({key: 1}))
            self._drop(1, "audit queue full")

    def _drop(self, n: int, why: str, *, always_log: bool = False) -> None:
        with self._drop_lock:
            self._dropped += n
            total = self._dropped
            now = time.monotonic()
            if not always_log and now - self._last_drop_log < _DROP_LOG_EVERY_S:
                return
            if not always_log:
                self._last_drop_log = now
        log.error("%s: audit events dropped (total %d since start)", why, total)

    # ------------------------------------------------------------------ worker

    def _collect(self) -> list[AuditEvent]:
        stopping = self._stop.is_set()
        try:
            first = self._q.get_nowait() if stopping else self._q.get(timeout=self._flush_s)
        except queue.Empty:
            return []
        batch = [first]
        deadline = time.monotonic() + (0 if stopping else self._flush_s)
        while len(batch) < self._batch_size:
            remaining = deadline - time.monotonic()
            try:
                batch.append(
                    self._q.get(timeout=remaining) if remaining > 0 else self._q.get_nowait()
                )
            except queue.Empty:
                break
        return batch

    def _connection(self) -> psycopg.Connection[tuple[object, ...]]:
        if self._conn is None or self._conn.closed:
            self._conn = psycopg.connect(self._conninfo, autocommit=True, connect_timeout=10)
        return self._conn

    def _close_conn(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(Exception):  # closing a broken connection
                self._conn.close()
            self._conn = None

    def _flush(self, batch: list[AuditEvent]) -> None:
        usage: Counter[TenantMonth] = Counter((e.tenant, month_of(e.ts)) for e in batch)
        conn = self._connection()
        with conn.transaction(), conn.cursor() as cur:
            cur.executemany(_INSERT, [_row(e) for e in batch])
            cur.executemany(_USAGE, [(t, m, n) for (t, m), n in usage.items()])
        self.written += len(batch)
        self._ledger.settle(usage)

    def _run(self) -> None:
        pending: list[AuditEvent] = []
        backoff = 0.5
        give_up_at: float | None = None
        while True:
            if not pending:
                pending = self._collect()
                if not pending:
                    if self._stop.is_set():
                        break
                    continue
            try:
                self._flush(pending)
                pending, backoff = [], 0.5
            except (psycopg.OperationalError, psycopg.InterfaceError) as e:
                # Database unreachable: keep the batch and retry; the queue absorbs new events
                # until it is full, then new events are dropped.
                self._close_conn()
                log.error(
                    "audit flush failed (%s); retrying %d events", type(e).__name__, len(pending)
                )
                if self._stop.is_set():
                    give_up_at = give_up_at or time.monotonic() + self._grace
                    if time.monotonic() > give_up_at:
                        self._discard(pending, "database unreachable at shutdown")
                        pending = []
                        self._discard(self._drain(), "database unreachable at shutdown")
                        break
                if self._stop.is_set():
                    time.sleep(0.2)
                else:
                    self._stop.wait(backoff)  # returns early when close() is called
                backoff = min(backoff * 2, 10.0)
            except psycopg.Error as e:
                # Rejected by the database (data or schema error): retrying will not help.
                # Never log the error text: it can quote row contents.
                self._discard(pending, f"audit batch rejected by the database ({type(e).__name__})")
                pending = []
        self._close_conn()

    def _drain(self) -> list[AuditEvent]:
        out: list[AuditEvent] = []
        while True:
            try:
                out.append(self._q.get_nowait())
            except queue.Empty:
                return out

    def _discard(self, batch: list[AuditEvent], why: str) -> None:
        if batch:
            self._ledger.settle(Counter((e.tenant, month_of(e.ts)) for e in batch))
            self._drop(len(batch), why, always_log=True)

    def close(self, timeout: float = 15.0) -> None:
        """Flush what is queued (bounded by timeout), then stop."""
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout)
