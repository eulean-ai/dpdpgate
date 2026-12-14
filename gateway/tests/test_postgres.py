"""Postgres mode against a real database. Skipped unless DPDPGATE_TEST_DATABASE_URL is set:

    docker run -d --name dpg-pg -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:17-alpine
    DPDPGATE_TEST_DATABASE_URL=postgresql://postgres:test@127.0.0.1:55432/postgres uv run pytest

Each test gets its own schema (search_path), so tests do not see each other's rows.
"""

from __future__ import annotations

import asyncio
import logging
import os
import threading
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from pydantic import SecretStr

BASE_URL = os.environ.get("DPDPGATE_TEST_DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not BASE_URL, reason="DPDPGATE_TEST_DATABASE_URL not set")
psycopg = pytest.importorskip("psycopg")

from dpdpgate import jsonio  # noqa: E402
from dpdpgate.app import create_app  # noqa: E402
from dpdpgate.config import Settings, hash_key, new_gateway_key  # noqa: E402
from dpdpgate.fakes import Fakes  # noqa: E402
from dpdpgate.store.migrate import migrate  # noqa: E402
from tests.conftest import UPSTREAM_KEY  # noqa: E402

POLL = 0.1
MASTER = Fernet.generate_key()


def schema_url(schema: str) -> str:
    sep = "&" if "?" in BASE_URL else "?"
    return f"{BASE_URL}{sep}options=-csearch_path%3D{schema}"


@pytest.fixture
def fresh_url() -> Iterator[str]:
    """A schema with nothing in it (not migrated)."""
    schema = "t_" + uuid.uuid4().hex[:12]
    with psycopg.connect(BASE_URL, autocommit=True) as c:
        c.execute(f"create schema {schema}")
    try:
        yield schema_url(schema)
    finally:
        with psycopg.connect(BASE_URL, autocommit=True) as c:
            c.execute(f"drop schema {schema} cascade")


@pytest.fixture
def url(fresh_url: str) -> str:
    assert migrate(fresh_url) == [1]
    return fresh_url


class Db:
    def __init__(self, url: str, upstream: str) -> None:
        self.conn = psycopg.connect(url, autocommit=True)
        self.upstream = upstream

    def sql(self, q: str, *params: Any) -> list[tuple[Any, ...]]:
        cur = self.conn.execute(q, params or None)
        return cur.fetchall() if cur.description else []

    def tenant(self, tid: str = "org1", limit: int | None = None, disabled: bool = False) -> str:
        self.sql(
            "insert into gw_tenants (id, monthly_request_limit, disabled) values (%s, %s, %s)",
            tid,
            limit,
            disabled,
        )
        return tid

    def app(
        self,
        aid: str = "app1",
        tenant: str = "org1",
        policy: Any = None,
        upstreams: Any = None,
        rpm: int | None = None,
    ) -> str:
        """Inserts the app and one key; returns the key (shown once, as the api does)."""
        ups = upstreams or {
            "openai": {"base_url": f"{self.upstream}/v1"},
            "anthropic": {"base_url": self.upstream},
        }
        self.sql(
            "insert into gw_apps (id, tenant_id, upstreams, policy, rate_limit_rpm)"
            " values (%s, %s, %s, %s, %s)",
            aid,
            tenant,
            psycopg.types.json.Jsonb(ups),
            psycopg.types.json.Jsonb(policy or {"packs": ["dpdp", "secrets"]}),
            rpm,
        )
        return self.key(aid)

    def key(self, aid: str) -> str:
        k = new_gateway_key()
        self.sql(
            "insert into gw_app_keys (key_sha256, app_id, hint) values (%s, %s, %s)",
            hash_key(k),
            aid,
            k[:12],
        )
        return k


@pytest.fixture
def db(url: str, mock_server: tuple[FastAPI, str]) -> Iterator[Db]:
    d = Db(url, mock_server[1])
    yield d
    d.conn.close()


Client = httpx.AsyncClient


@asynccontextmanager
async def gateway(url: str, poll: float = POLL) -> AsyncIterator[Client]:
    settings = Settings(
        audit_hmac_key=SecretStr("t" * 40),
        database_url=SecretStr(url),
        db_poll_seconds=poll,
        master_key=SecretStr(MASTER.decode()),
        _env_file=None,  # type: ignore[call-arg]
    )
    gw = create_app(settings)
    async with (
        gw.router.lifespan_context(gw),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=gw), base_url="http://gw") as c,
    ):
        yield c
    # leaving the lifespan flushed the audit queue and stopped the poller


async def eventually(check: Callable[[], Awaitable[bool]], timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while not await check():
        if loop.time() > end:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(POLL / 2)


def chat(text: str) -> dict[str, Any]:
    return {"model": "mock", "messages": [{"role": "user", "content": text}]}


def hdr(key: str) -> dict[str, str]:
    return {"x-dpdpgate-key": key, "authorization": f"Bearer {UPSTREAM_KEY}"}


# ---------------------------------------------------------------- migrations


def test_migrate_twice_is_a_noop(url: str) -> None:
    assert migrate(url) == []
    with psycopg.connect(url) as c:
        assert c.execute("select version from gw_schema_migrations").fetchall() == [(1,)]
        assert c.execute("select version from gw_config_version").fetchall() == [(0,)]


def test_concurrent_migrate_applies_once(fresh_url: str) -> None:
    results: list[list[int]] = []
    threads = [
        threading.Thread(target=lambda: results.append(migrate(fresh_url))) for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [[], [], [], [1]]


def test_startup_without_schema_says_migrate(fresh_url: str) -> None:
    settings = Settings(
        audit_hmac_key=SecretStr("t" * 40),
        database_url=SecretStr(fresh_url),
        _env_file=None,  # type: ignore[call-arg]
    )
    with pytest.raises(RuntimeError, match="dpdpgate db migrate"):
        create_app(settings)


def test_cli_migrate(url: str, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    from dpdpgate.cli import main

    monkeypatch.setenv("DPDPGATE_DATABASE_URL", url)
    assert main(["db", "migrate"]) == 0
    assert "up to date" in capsys.readouterr().out


# ---------------------------------------------------------------- registry


async def test_app_lifecycle_without_restart(db: Db, url: str, fakes: Fakes) -> None:
    async with gateway(url) as c:
        db.tenant()
        key = db.app()

        async def works() -> bool:
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
            return r.status_code == 200

        await eventually(works)  # created in the database, usable within the poll interval

        # policy edit takes effect without restart
        pan = fakes.pan()
        r = await c.post("/v1/chat/completions", json=chat(f"PAN {pan}"), headers=hdr(key))
        assert r.headers["x-dpdpgate-decision"] == "tokenise"
        db.sql(
            "update gw_apps set policy = %s where id = 'app1'",
            psycopg.types.json.Jsonb(
                {"packs": ["dpdp"], "overrides": {"dpdp.pan": {"action": "block"}}}
            ),
        )

        async def blocked() -> bool:
            r = await c.post("/v1/chat/completions", json=chat(f"PAN {pan}"), headers=hdr(key))
            return r.status_code == 403

        await eventually(blocked)

        # second key works; revoking the first stops it, the second keeps working
        key2 = db.key("app1")
        db.sql("update gw_app_keys set revoked_at = now() where key_sha256 = %s", hash_key(key))

        async def revoked() -> bool:
            r1 = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
            r2 = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key2))
            return r1.status_code == 401 and r2.status_code == 200

        await eventually(revoked)

        # disabled app: 401 like an unknown key
        db.sql("update gw_apps set disabled = true where id = 'app1'")

        async def app_off() -> bool:
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key2))
            return r.status_code == 401

        await eventually(app_off)


async def test_new_key_works_on_its_first_request(db: Db, url: str) -> None:
    # Slow poll: without the reload on an unknown key, this key would be refused for 30 s.
    async with gateway(url, poll=30) as c:
        db.tenant()
        key = db.app()
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
        assert r.status_code == 200
        assert loop.time() - t0 < 2
        # a key that does not exist is still refused, after a bounded wait
        t0 = loop.time()
        r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(new_gateway_key()))
        assert r.status_code == 401
        assert loop.time() - t0 < 2.5


async def test_disabled_tenant_is_403(db: Db, url: str) -> None:
    db.tenant(disabled=True)
    key = db.app()
    async with gateway(url) as c:
        r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
        assert r.status_code == 403
        assert r.json()["error"] == {
            "message": "This organisation is disabled.",
            "type": "permission_error",
            "code": "permission_error",
            "param": None,
        }
        r = await c.post("/v1/dpdpgate/inspect", json={"text": "hi"}, headers=hdr(key))
        assert r.status_code == 403
        db.sql("update gw_tenants set disabled = false")

        async def on() -> bool:
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
            return r.status_code == 200

        await eventually(on)
    assert db.sql("select count(*) from gw_audit_events") == [(1,)]  # rejections not audited


async def test_bad_app_row_does_not_break_others(
    db: Db, url: str, caplog: pytest.LogCaptureFixture
) -> None:
    db.tenant()
    good = db.app("good")
    bad = db.app("bad", policy={"packs": ["no-such-pack"]})
    with caplog.at_level(logging.ERROR, logger="dpdpgate.store"):
        async with gateway(url) as c:
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(good))
            assert r.status_code == 200
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(bad))
            assert r.status_code == 401
            assert "skipping app bad: unknown packs" in caplog.text
            # fixing the row brings it back
            db.sql(
                "update gw_apps set policy = %s where id = 'bad'",
                psycopg.types.json.Jsonb({"packs": ["dpdp"]}),
            )

            async def fixed() -> bool:
                r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(bad))
                return r.status_code == 200

            await eventually(fixed)
    assert good not in caplog.text and bad not in caplog.text


async def test_stored_provider_key(db: Db, url: str, mock_server: tuple[FastAPI, str]) -> None:
    mock, base = mock_server
    enc = Fernet(MASTER).encrypt(UPSTREAM_KEY.encode()).decode()
    db.tenant()
    key = db.app(
        upstreams={"openai": {"base_url": f"{base}/v1", "key_mode": "stored", "key_enc": enc}}
    )
    mock.state.received = []
    async with gateway(url) as c:
        r = await c.post(
            "/v1/chat/completions", json=chat("hi"), headers={"authorization": f"Bearer {key}"}
        )
        assert r.status_code == 200
    assert mock.state.received[-1]["headers"]["authorization"] == f"Bearer {UPSTREAM_KEY}"


# ---------------------------------------------------------------- quota, audit, usage


async def test_monthly_quota(db: Db, url: str) -> None:
    db.tenant(limit=3)
    key = db.app()
    async with gateway(url) as c:
        codes = []
        for _ in range(5):
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
            codes.append(r.status_code)
        assert codes == [200, 200, 200, 429, 429]
        assert r.headers["x-dpdpgate-quota"] == "exceeded"
        assert r.json()["error"]["type"] == "rate_limit_error"
        assert r.json()["error"]["message"] == (
            "Monthly request limit reached for this plan. Upgrade or contact us."
        )
        r = await c.post("/v1/dpdpgate/inspect", json={"text": "hi"}, headers=hdr(key))
        assert r.status_code == 429
        # raising the limit in the database lifts it without restart
        db.sql("update gw_tenants set monthly_request_limit = 4")

        async def lifted() -> bool:
            r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
            return r.status_code == 200

        await eventually(lifted)
    assert db.sql("select requests from gw_usage") == [(4,)]  # rejections are not counted


async def test_quota_counts_usage_from_other_replicas(db: Db, url: str) -> None:
    db.tenant(limit=10)
    key = db.app()
    db.sql(
        "insert into gw_usage (tenant_id, month, requests)"
        " values ('org1', date_trunc('month', now() at time zone 'utc')::date, 9)"
    )
    async with gateway(url) as c:
        r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
        assert r.status_code == 200
        r = await c.post("/v1/chat/completions", json=chat("hi"), headers=hdr(key))
        assert r.status_code == 429


async def test_audit_rows_and_usage(db: Db, url: str, fakes: Fakes) -> None:
    db.tenant()
    key = db.app(policy={"packs": ["dpdp"], "overrides": {"dpdp.aadhaar": {"action": "block"}}})
    pan, aadhaar = fakes.pan(), fakes.aadhaar()
    async with gateway(url) as c:
        r = await c.post("/v1/chat/completions", json=chat(f"PAN {pan}"), headers=hdr(key))
        assert r.status_code == 200
        r = await c.post("/v1/chat/completions", json=chat(f"UID {aadhaar}"), headers=hdr(key))
        assert r.status_code == 403
        r = await c.post("/v1/dpdpgate/inspect", json={"text": f"PAN {pan}"}, headers=hdr(key))
        assert r.status_code == 200
        inspect_id = r.json()["request_id"]
        r = await c.post("/v1/chat/completions", json=chat("hi"))  # no key: not audited
        assert r.status_code == 401

        async def flushed() -> bool:  # written while running (flush every 1 s), not only at exit
            return db.sql("select count(*) from gw_audit_events") == [(3,)]

        await eventually(flushed)
    rows = db.sql(
        "select protocol, model, stream, decision, finding_count, findings, response_findings,"
        " upstream_status, tenant_id, app_id, request_id, error from gw_audit_events order by id"
    )
    assert [(r[0], r[3], r[4], r[7]) for r in rows] == [
        ("openai", "tokenise", 1, 200),
        ("openai", "block", 1, None),
        ("inspect", "tokenise", 1, None),
    ]
    insp = rows[2]
    assert insp[1] is None and insp[2] is False and insp[10] == inspect_id
    assert all(r[8] == "org1" and r[9] == "app1" for r in rows)
    assert rows[1][11] == "policy_violation"
    f = rows[0][5][0]
    assert f["rule_id"] == "dpdp.pan" and f["masked"] == "X" * 6 + pan[-4:]
    assert len(f["value_hmac"]) == 32
    dump = jsonio.dumps([list(r[5]) + list(r[6]) for r in rows]).decode()
    assert pan not in dump and aadhaar not in dump
    assert db.sql("select requests from gw_usage") == [(3,)]


async def test_inspect_endpoint_postgres_mode(db: Db, url: str, fakes: Fakes) -> None:
    db.tenant()
    key = db.app()
    aadhaar = fakes.aadhaar()
    async with gateway(url) as c:
        r = await c.post(
            "/v1/dpdpgate/inspect",
            json={"text": f"My aadhaar is {aadhaar}"},
            headers={"x-dpdpgate-key": key},
        )
    assert r.status_code == 200
    out = r.json()
    assert out["decision"] == "tokenise"
    assert out["redacted"] == "My aadhaar is [AADHAAR_1]"
    assert out["findings"][0]["rule_id"] == "dpdp.aadhaar"
    assert out["findings"][0]["start"] == 14
    assert aadhaar not in r.text
