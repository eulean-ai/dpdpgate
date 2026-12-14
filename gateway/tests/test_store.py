"""Postgres mode without a database: settings, migrations on disk, registry snapshots, quota
accounting and the audit queue. Real-database tests: test_postgres.py."""

from __future__ import annotations

import logging
import time
from collections import Counter
from datetime import UTC, date, datetime, timedelta, timezone
from typing import Any

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr, ValidationError

pytest.importorskip("psycopg")

from dpdpgate.audit import AuditEvent
from dpdpgate.cli import main as cli_main
from dpdpgate.config import Admission, Settings, hash_key, new_gateway_key
from dpdpgate.store.audit import PgAuditSink, UsageLedger, month_of
from dpdpgate.store.migrate import migrations
from dpdpgate.store.registry import AppRow, PgRegistry, TenantRow, current_month
from tests.conftest import CATALOG

URL = "postgresql://gw:pw@db.invalid:5432/gw"
UP = {"openai": {"base_url": "http://127.0.0.1:9/v1"}}
POLICY = {"packs": ["dpdp"]}


def settings(**kw: Any) -> Settings:
    return Settings(audit_hmac_key=SecretStr("t" * 40), _env_file=None, **kw)  # type: ignore[call-arg]


def test_settings_postgres_mode() -> None:
    s = settings(database_url=SecretStr(URL), db_poll_seconds=0.5)
    assert s.database_url is not None and s.db_poll_seconds == 0.5
    assert URL not in repr(s)  # SecretStr: the password never shows in logs
    assert settings().db_poll_seconds == 2.0
    with pytest.raises(ValidationError, match="postgresql://"):
        settings(database_url=SecretStr("mysql://x"))
    with pytest.raises(ValidationError, match="use one"):
        settings(database_url=SecretStr(URL), config_yaml="apps: []")
    with pytest.raises(ValidationError, match="use one"):
        Settings(database_url=SecretStr(URL), quickstart=True, _env_file=None)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        settings(database_url=SecretStr(URL), db_poll_seconds=0)


def test_migration_files() -> None:
    ms = migrations()
    assert [m.version for m in ms] == list(range(1, len(ms) + 1))
    sql = ms[0].sql
    for table in (
        "gw_config_version",
        "gw_tenants",
        "gw_apps",
        "gw_app_keys",
        "gw_audit_events",
        "gw_usage",
    ):
        assert f"create table {table} (" in sql
    assert chr(0x2014) not in sql  # plain dash only


def test_cli_db_migrate_needs_url(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DPDPGATE_DATABASE_URL", raising=False)
    assert cli_main(["db", "migrate"]) == 2
    assert "DPDPGATE_DATABASE_URL" in capsys.readouterr().err


# ---------------------------------------------------------------- registry snapshots


def registry(master: str | None = None, ledger: UsageLedger | None = None) -> PgRegistry:
    return PgRegistry(None, CATALOG, SecretStr(master) if master else None, ledger)


def app(id: str, tenant: str = "t1", **kw: Any) -> AppRow:
    return AppRow(id, tenant, kw.get("upstreams", UP), kw.get("policy", POLICY), kw.get("rpm"))


TENANTS = [TenantRow("t1", None, False)]


def test_registry_lookup_keys_and_rebuild() -> None:
    reg = registry()
    k1, k2, k3 = new_gateway_key(), new_gateway_key(), new_gateway_key()
    reg.apply_config(
        1,
        TENANTS,
        [app("a1", rpm=0), app("a2")],
        [(hash_key(k1), "a1"), (hash_key(k2), "a1"), (hash_key(k3), "a2")],
    )
    rt1 = reg.lookup(k1)
    assert rt1 is not None and rt1 is reg.lookup(k2) and rt1.cfg.id == "a1"
    assert rt1.cfg.tenant == "t1" and rt1.cfg.rate_limit_rpm == 0
    assert reg.lookup(new_gateway_key()) is None
    assert reg.admit(rt1) is Admission.OK

    # unchanged app keeps its compiled runtime; revoked key (absent) stops working
    reg.apply_config(2, TENANTS, [app("a1", rpm=0), app("a2")], [(hash_key(k1), "a1")])
    rt = reg.lookup(k1)
    assert rt is not None and rt.inspector is rt1.inspector  # not recompiled
    assert reg.lookup(k2) is None and reg.lookup(k3) is None
    # policy edit: new runtime with the new policy
    reg.apply_config(
        3, TENANTS, [app("a1", rpm=0, policy={"packs": ["secrets"]})], [(hash_key(k1), "a1")]
    )
    rt = reg.lookup(k1)
    assert rt is not None and rt is not rt1 and rt.cfg.policy.packs == ["secrets"]
    assert reg.version == 3


def test_bad_rows_are_skipped_and_logged_without_secrets(caplog: pytest.LogCaptureFixture) -> None:
    mk = Fernet.generate_key()
    good_enc = Fernet(mk).encrypt(b"sk-fake-provider-key").decode()
    other_enc = Fernet(Fernet.generate_key()).encrypt(b"sk-fake-other-key").decode()
    rows = [
        app("ok"),
        app(
            "stored-ok",
            upstreams={
                "openai": {"base_url": "http://x/v1", "key_mode": "stored", "key_enc": good_enc}
            },
        ),
        app("bad-policy", policy={"packs": ["nope"]}),
        app("bad-json", policy="not an object"),
        app("bad-url", upstreams={"openai": {"base_url": "ftp://x"}}),
        app("bad-extra", upstreams={"openai": {"base_url": "http://x", "key_enc": "z", "zzz": 1}}),
        app(
            "wrong-master",
            upstreams={
                "openai": {"base_url": "http://x/v1", "key_mode": "stored", "key_enc": other_enc}
            },
        ),
        app(
            "env-mode",
            upstreams={
                "openai": {
                    "base_url": "http://x/v1",
                    "key_mode": "env",
                    "key_env": "DPDPGATE_MASTER_KEY",
                }
            },
        ),
    ]
    keys = {r.id: new_gateway_key() for r in rows}
    reg = registry(mk.decode())
    with caplog.at_level(logging.ERROR, logger="dpdpgate.store"):
        reg.apply_config(1, TENANTS, rows, [(hash_key(k), a) for a, k in keys.items()])
    assert reg.lookup(keys["ok"]) is not None
    stored = reg.lookup(keys["stored-ok"])
    assert stored is not None
    assert reg.upstream_key(stored.cfg.upstreams["openai"]) == "sk-fake-provider-key"
    for bad in ("bad-policy", "bad-json", "bad-url", "bad-extra", "wrong-master", "env-mode"):
        assert reg.lookup(keys[bad]) is None
        assert f"skipping app {bad}:" in caplog.text
    assert "not allowed" in caplog.text and "cannot be decrypted" in caplog.text
    for secret in (good_enc, other_enc, "sk-fake", "ftp://x", mk.decode(), *keys.values()):
        assert secret not in caplog.text


def test_app_without_keys_is_not_built(caplog: pytest.LogCaptureFixture) -> None:
    reg = registry()
    with caplog.at_level(logging.ERROR, logger="dpdpgate.store"):
        reg.apply_config(1, TENANTS, [app("keyless", policy={"packs": ["nope"]})], [])
    assert caplog.text == ""


def test_disabled_tenant_and_quota_accounting() -> None:
    ledger = UsageLedger()
    reg = registry(ledger=ledger)
    k_off, k_q = new_gateway_key(), new_gateway_key()
    reg.apply_config(
        1,
        [TenantRow("off", None, True), TenantRow("q", 5, False)],
        [app("a-off", tenant="off"), app("a-q", tenant="q")],
        [(hash_key(k_off), "a-off"), (hash_key(k_q), "a-q")],
    )
    off, q = reg.lookup(k_off), reg.lookup(k_q)
    assert off is not None and q is not None
    assert reg.admit(off) is Admission.TENANT_DISABLED

    m = current_month()
    reg.apply_usage(m, {"q": 3}, ledger.settled_snapshot())
    assert reg.used("q") == 3 and reg.admit(q) is Admission.OK
    ledger.count(("q", m))
    assert reg.used("q") == 4 and reg.admit(q) is Admission.OK
    ledger.count(("q", m))
    assert reg.used("q") == 5 and reg.admit(q) is Admission.QUOTA_EXCEEDED
    # both flushed: the next poll reads 5 from gw_usage and nothing is counted twice
    ledger.settle(Counter({("q", m): 2}))
    assert reg.used("q") == 5  # until the next poll the snapshot base still applies
    reg.apply_usage(m, {"q": 5}, ledger.settled_snapshot())
    assert reg.used("q") == 5
    # a new month starts from zero even before the next poll
    nxt = (m + timedelta(days=32)).replace(day=1)
    assert reg.used("q", nxt) == 0
    # limit 0: nothing allowed
    reg.apply_config(
        2, [TenantRow("q", 0, False)], [app("a-q", tenant="q")], [(hash_key(k_q), "a-q")]
    )
    q = reg.lookup(k_q)
    assert q is not None and reg.admit(q) is Admission.QUOTA_EXCEEDED


def test_month_of_is_utc() -> None:
    ist = timezone(timedelta(hours=5, minutes=30))
    assert month_of(datetime(2026, 12, 1, 2, 0, tzinfo=ist)) == date(2026, 11, 1)
    assert month_of(datetime(2026, 12, 31, 23, 0, tzinfo=UTC)) == date(2026, 12, 1)


# ---------------------------------------------------------------- audit queue


def event(i: int = 0, tenant: str = "t1") -> AuditEvent:
    return AuditEvent(
        ts=datetime.now(UTC),
        request_id=f"r{i}",
        tenant=tenant,
        app="a1",
        protocol="openai",
        model="m",
        stream=False,
        decision="allow",
        findings=[],
        response_findings=[],
        upstream_status=200,
        gateway_ms=1.0,
        total_ms=2.0,
    )


def test_audit_queue_full_drops_without_blocking(caplog: pytest.LogCaptureFixture) -> None:
    ledger = UsageLedger()
    sink = PgAuditSink(URL, ledger, max_queue=3, start=False)  # worker not running: queue fills
    t0 = time.perf_counter()
    with caplog.at_level(logging.ERROR, logger="dpdpgate.store"):
        for i in range(1000):
            sink.write(event(i))
    assert time.perf_counter() - t0 < 1.0
    assert sink.dropped == 997
    assert caplog.text.count("audit queue full") == 1  # rate-limited error log
    key = ("t1", current_month())
    # dropped events are settled at once, so only queued ones count towards the quota
    assert ledger.counted(key) - ledger.settled_snapshot()[key] == 3


def test_audit_sink_survives_unreachable_database(caplog: pytest.LogCaptureFixture) -> None:
    sink = PgAuditSink(
        "postgresql://u:p@127.0.0.1:1/x", flush_seconds=0.05, max_queue=10, shutdown_grace=0.2
    )
    with caplog.at_level(logging.ERROR, logger="dpdpgate.store"):
        for i in range(5):
            sink.write(event(i))
        time.sleep(0.3)
        sink.close(timeout=10)
    assert "audit flush failed (OperationalError)" in caplog.text
    assert sink.written == 0 and sink.dropped == 5  # given up at shutdown, counted
    assert "u:p@" not in caplog.text
