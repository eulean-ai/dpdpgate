"""Schema migrations for the gw_* tables: numbered SQL files, applied once each, in order.

`dpdpgate db migrate` runs this. Safe to run from several replicas at once (a session-level
pg_advisory_lock serialises them) and safe to run again (applied versions are skipped).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources

import psycopg

# pg_advisory_lock key: "dpdg" as a 32-bit integer. Any fixed value works; it only has to be
# the same for every gateway sharing the database.
LOCK_KEY = 0x64706467
_NAME = re.compile(r"^(\d{4})_[a-z0-9_]+\.sql$")


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    sql: str


def migrations() -> list[Migration]:
    out: list[Migration] = []
    folder = resources.files("dpdpgate.store") / "migrations"
    for f in folder.iterdir():
        m = _NAME.match(f.name)
        if m:
            out.append(Migration(int(m.group(1)), f.name, f.read_text(encoding="utf-8")))
    out.sort(key=lambda m: m.version)
    versions = [m.version for m in out]
    if len(set(versions)) != len(versions):
        raise RuntimeError("duplicate migration version")
    return out


def migrate(conninfo: str) -> list[int]:
    """Apply pending migrations. Returns the versions applied by this call (empty: up to date)."""
    applied: list[int] = []
    with psycopg.connect(conninfo, autocommit=True, connect_timeout=10) as conn:
        conn.execute("select pg_advisory_lock(%s)", (LOCK_KEY,))
        try:
            conn.execute(
                "create table if not exists gw_schema_migrations ("
                " version integer primary key,"
                " applied_at timestamptz not null default now())"
            )
            done = {r[0] for r in conn.execute("select version from gw_schema_migrations")}
            for m in migrations():
                if m.version in done:
                    continue
                with conn.transaction():
                    # No parameters: psycopg sends the file as one multi-statement query.
                    conn.execute(m.sql.encode())
                    conn.execute(
                        "insert into gw_schema_migrations (version) values (%s)", (m.version,)
                    )
                applied.append(m.version)
        finally:
            conn.execute("select pg_advisory_unlock(%s)", (LOCK_KEY,))
    return applied
