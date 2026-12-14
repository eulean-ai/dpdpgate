"""App registry backed by the gw_* tables, rebuilt in the background when the config changes.

Lookups are served from an in-memory snapshot (no database call on the request path). A
poll thread reads gw_config_version every DPDPGATE_DB_POLL_SECONDS; when it changed, all
tenants, enabled apps and non-revoked keys are read in one transaction, compiled, and swapped
in as a new snapshot. An app row that does not validate is logged by app id and skipped;
the other apps keep working. If the database is unreachable the last snapshot keeps serving.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from typing import Any

import psycopg
from cryptography.fernet import InvalidToken
from psycopg.errors import UndefinedTable
from pydantic import SecretStr, ValidationError

from ..catalog import Catalog
from ..config import Admission, AppConfig, AppRuntime, GatewayConfig, Registry, hash_key
from .audit import TenantMonth, UsageLedger

log = logging.getLogger("dpdpgate.store")


@dataclass(frozen=True, slots=True)
class TenantRow:
    id: str
    monthly_request_limit: int | None
    disabled: bool


@dataclass(frozen=True, slots=True)
class AppRow:
    id: str
    tenant_id: str
    upstreams: Any  # jsonb as decoded by psycopg
    policy: Any
    rate_limit_rpm: int | None


@dataclass(frozen=True, slots=True)
class _Config:
    version: int
    by_hash: dict[str, AppRuntime]
    tenants: dict[str, TenantRow]
    # app id -> (fingerprint of its row, runtime): unchanged apps are not recompiled
    built: dict[str, tuple[str, AppRuntime]] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _Usage:
    month: date | None
    requests: dict[str, int]  # tenant -> gw_usage.requests for month, as read
    settled: dict[TenantMonth, int]  # ledger settled counts just before that read


def current_month() -> date:
    now = datetime.now(UTC)
    return date(now.year, now.month, 1)


def describe(e: BaseException) -> str:
    """Why an app row was rejected, without echoing row contents (keys, policy values)."""
    if isinstance(e, ValidationError):
        parts = [
            f"{'.'.join(str(p) for p in err['loc']) or '(row)'}: {err['type']}"
            for err in e.errors(include_input=False, include_url=False)
        ]
        return "invalid " + "; ".join(parts[:5]) + (" ..." if len(parts) > 5 else "")
    if isinstance(e, InvalidToken):
        return "stored provider key cannot be decrypted with DPDPGATE_MASTER_KEY"
    if isinstance(e, ValueError):
        return str(e)  # our own messages: ids and pack names only
    return type(e).__name__


class PgRegistry(Registry):
    def __init__(
        self,
        conninfo: str | None,
        catalog: Catalog,
        master_key: SecretStr | None,
        ledger: UsageLedger | None = None,
        *,
        poll_seconds: float = 2.0,
        start: bool = True,
    ) -> None:
        """conninfo None: no database (tests feed rows with apply_config/apply_usage)."""
        super().__init__(GatewayConfig(apps=[]), catalog, master_key, env={})
        self._conninfo = conninfo
        self._ledger = ledger or UsageLedger()
        self._poll = poll_seconds
        self._config = _Config(version=-1, by_hash={}, tenants={})
        self._usage = _Usage(None, {}, {})
        self._conn: psycopg.Connection[tuple[Any, ...]] | None = None
        self._stop = threading.Event()
        self._kick = threading.Event()  # set: reload now instead of waiting for the next poll
        self._started = 0  # polls started / finished, for reload_soon waiters
        self._polls = 0
        self._thread = threading.Thread(target=self._run, name="dpdpgate-registry", daemon=True)
        if conninfo is not None:
            try:
                self.refresh()  # fail startup if the database or schema is not there
            except UndefinedTable:
                self._close_conn()
                raise RuntimeError(
                    "gw_* tables not found: run `dpdpgate db migrate` first"
                ) from None
            if start:
                self._thread.start()

    # ------------------------------------------------------------------ lookups (request path)

    def lookup(self, gateway_key: str) -> AppRuntime | None:
        return self._config.by_hash.get(hash_key(gateway_key))

    def admit(self, rt: AppRuntime) -> Admission:
        tenant = self._config.tenants.get(rt.cfg.tenant)
        if tenant is None or tenant.disabled:
            return Admission.TENANT_DISABLED
        limit = tenant.monthly_request_limit
        if limit is not None and self.used(tenant.id) >= limit:
            return Admission.QUOTA_EXCEEDED
        return Admission.OK

    def used(self, tenant: str, month: date | None = None) -> int:
        """Requests this month: gw_usage as last read plus local requests not yet in it."""
        month = month or current_month()
        u = self._usage
        same = u.month == month
        db = u.requests.get(tenant, 0) if same else 0
        base = u.settled.get((tenant, month), 0) if same else 0
        return db + self._ledger.counted((tenant, month)) - base

    @property
    def version(self) -> int:
        return self._config.version

    # ------------------------------------------------------------------ building

    def apply_config(
        self,
        version: int,
        tenants: Iterable[TenantRow],
        apps: Iterable[AppRow],
        keys: Iterable[tuple[str, str]],
    ) -> None:
        """Build a new snapshot from rows and swap it in. keys: (key_sha256, app_id)."""
        prev = self._config.built
        keys_by_app: dict[str, list[str]] = {}
        for key_sha256, app_id in keys:
            keys_by_app.setdefault(app_id, []).append(key_sha256)
        by_hash: dict[str, AppRuntime] = {}
        built: dict[str, tuple[str, AppRuntime]] = {}
        skipped = 0
        for row in apps:
            hashes = sorted(keys_by_app.get(row.id, []))
            if not hashes:
                continue  # no usable key: nothing can reach this app
            fp = json.dumps(
                [row.tenant_id, row.upstreams, row.policy, row.rate_limit_rpm],
                sort_keys=True,
                default=str,
            )
            cached = prev.get(row.id)
            if cached is not None and cached[0] == fp:
                rt = cached[1]
                if rt.cfg.key_sha256 != hashes[0]:  # keys changed, app did not: no recompile
                    rt = replace(rt, cfg=rt.cfg.model_copy(update={"key_sha256": hashes[0]}))
            else:
                try:
                    cfg = AppConfig.model_validate(
                        {
                            "id": row.id,
                            "tenant": row.tenant_id,
                            "key_sha256": hashes[0],
                            "upstreams": row.upstreams,
                            "policy": row.policy,
                            "rate_limit_rpm": row.rate_limit_rpm,
                        }
                    )
                    # key_mode env is refused: an env var name in a database row must not be
                    # able to send the gateway's own environment to an upstream.
                    rt = self.build_runtime(cfg, None, allow_env=False)
                except Exception as e:
                    skipped += 1
                    log.error("skipping app %s: %s", row.id, describe(e))
                    continue
            built[row.id] = (fp, rt)
            for h in hashes:
                by_hash[h] = rt
        self._config = _Config(version, by_hash, {t.id: t for t in tenants}, built)
        log.info(
            "config version %d loaded: %d apps, %d keys, %d apps skipped",
            version,
            len(built),
            len(by_hash),
            skipped,
        )

    def apply_usage(
        self, month: date, requests: Mapping[str, int], settled: Mapping[TenantMonth, int]
    ) -> None:
        self._usage = _Usage(month, dict(requests), dict(settled))

    # ------------------------------------------------------------------ database

    def _connection(self) -> psycopg.Connection[tuple[Any, ...]]:
        assert self._conninfo is not None
        if self._conn is None or self._conn.closed:
            self._conn = psycopg.connect(self._conninfo, connect_timeout=10)
            self._conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
            self._conn.read_only = True
        return self._conn

    def _close_conn(self) -> None:
        if self._conn is not None:
            with contextlib.suppress(Exception):  # closing a broken connection
                self._conn.close()
            self._conn = None

    def refresh(self) -> None:
        """One poll: reload the config if gw_config_version moved; always reread usage."""
        conn = self._connection()
        settled = self._ledger.settled_snapshot()  # before the read: see UsageLedger
        month = current_month()
        with conn.transaction():
            row = conn.execute("select version from gw_config_version where id = 1").fetchone()
            version = int(row[0]) if row else 0
            if version != self._config.version:
                tenants = [
                    TenantRow(r[0], r[1], r[2])
                    for r in conn.execute(
                        "select id, monthly_request_limit, disabled from gw_tenants"
                    )
                ]
                apps = [
                    AppRow(r[0], r[1], r[2], r[3], r[4])
                    for r in conn.execute(
                        "select id, tenant_id, upstreams, policy, rate_limit_rpm"
                        " from gw_apps where not disabled"
                    )
                ]
                keys = [
                    (r[0], r[1])
                    for r in conn.execute(
                        "select key_sha256, app_id from gw_app_keys where revoked_at is null"
                    )
                ]
                self.apply_config(version, tenants, apps, keys)
            usage = {
                r[0]: int(r[1])
                for r in conn.execute(
                    "select tenant_id, requests from gw_usage where month = %s", (month,)
                )
            }
        self.apply_usage(month, usage, settled)

    async def reload_soon(self, timeout_s: float) -> bool:
        """A key we do not know may be brand new: poll now rather than in up to poll_seconds."""
        if self._conninfo is None or not self._thread.is_alive():
            return False
        # Wait for a poll that STARTS after this call: one already running may have read the
        # tables before the key was written.
        target = self._started + 1
        self._kick.set()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            await asyncio.sleep(0.05)
            if self._polls >= target:
                return True
        return False

    def _run(self) -> None:
        last = 0.0
        while True:
            self._kick.wait(self._poll)
            if self._stop.is_set():
                return
            # Forced reloads (unknown keys) are capped at 4 a second, so a flood of bad keys
            # costs the database at most that many small reads.
            wait = last + 0.25 - time.monotonic()
            if wait > 0 and self._stop.wait(wait):
                return
            self._kick.clear()
            last = time.monotonic()
            self._started += 1
            try:
                self.refresh()
            except Exception as e:
                # Never log the message: it may carry connection details.
                log.error(
                    "config poll failed (%s); serving config version %d",
                    type(e).__name__,
                    self._config.version,
                )
                self._close_conn()
            self._polls += 1

    def close(self) -> None:
        self._stop.set()
        self._kick.set()
        if self._thread.is_alive():
            self._thread.join(10)
        self._close_conn()
