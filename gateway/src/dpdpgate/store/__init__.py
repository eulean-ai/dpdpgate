"""Postgres mode (M2): app registry, tenant state, audit and usage in Postgres.

The gateway owns the gw_* tables (migrations/). A control plane (for example the hosted
product) writes tenants, apps, keys and policies; the gateway reads them, polls
gw_config_version for changes, and writes audit events and monthly usage. Needs the
`postgres` extra (psycopg 3). Nothing here runs on the request path: the registry is served
from memory and audit events go through a bounded in-process queue.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..config import Settings
    from .audit import PgAuditSink
    from .registry import PgRegistry

MISSING_DRIVER = "Postgres mode needs the postgres extra: pip install 'dpdpgate[postgres]'"


def require_driver() -> None:
    try:
        import psycopg  # noqa: F401
    except ImportError:
        raise RuntimeError(MISSING_DRIVER) from None


def open_postgres(settings: Settings) -> tuple[PgRegistry, PgAuditSink]:
    """Registry and audit sink sharing one usage ledger (for the monthly quota)."""
    require_driver()
    from ..config import settings_catalog
    from .audit import PgAuditSink, UsageLedger
    from .registry import PgRegistry

    assert settings.database_url is not None
    conninfo = settings.database_url.get_secret_value()
    ledger = UsageLedger()
    registry = PgRegistry(
        conninfo,
        settings_catalog(settings),
        settings.master_key,
        ledger,
        poll_seconds=settings.db_poll_seconds,
    )
    return registry, PgAuditSink(conninfo, ledger)
