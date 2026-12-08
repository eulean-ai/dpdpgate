from __future__ import annotations

import socket
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Any

import httpx
import pytest
import uvicorn
from cryptography.fernet import Fernet
from fastapi import FastAPI
from pydantic import SecretStr

from dpdpgate.app import create_app
from dpdpgate.audit import MemorySink
from dpdpgate.catalog import Catalog, load_catalog
from dpdpgate.config import GatewayConfig, Registry, Settings, hash_key, new_gateway_key
from dpdpgate.fakes import Fakes
from tools.mock_upstream import create_mock

CATALOG = load_catalog()
UPSTREAM_KEY = "sk-test-upstream-0000"  # fake provider key the mock receives


@pytest.fixture
def fakes() -> Fakes:
    return Fakes(seed=1234)


def make_settings(**kw: Any) -> Settings:
    return Settings(audit_hmac_key=SecretStr("t" * 40), **kw)  # type: ignore[call-arg]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class ServerThread(threading.Thread):
    """Run an ASGI app on a real socket in a background thread."""

    def __init__(self, app: Any, port: int | None = None) -> None:
        super().__init__(daemon=True)
        self.port = port or free_port()
        self.server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning")
        )

    def run(self) -> None:
        self.server.run()

    def __enter__(self) -> ServerThread:
        self.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.01)
        return self

    def __exit__(self, *a: object) -> None:
        self.server.should_exit = True
        self.join(5)


@pytest.fixture(scope="session")
def mock_server() -> Iterator[tuple[FastAPI, str]]:
    """One real-socket mock upstream for the session; each harness resets its request log."""
    mock = create_mock()
    with ServerThread(mock) as srv:
        yield mock, f"http://127.0.0.1:{srv.port}"


class Harness:
    def __init__(self, gw: FastAPI, mock: FastAPI, sink: MemorySink, keys: dict[str, str]):
        self.gw, self.mock, self.sink, self.keys = gw, mock, sink, keys
        self.client: httpx.AsyncClient

    @property
    def received(self) -> list[dict[str, Any]]:
        return self.mock.state.received  # type: ignore[no-any-return]

    def headers(self, app: str = "default", **extra: str) -> dict[str, str]:
        return {
            "x-dpdpgate-key": self.keys[app],
            "authorization": f"Bearer {UPSTREAM_KEY}",
            **extra,
        }


def build_config(
    keys: dict[str, str], master: Fernet, policies: dict[str, dict[str, Any]], base: str
) -> GatewayConfig:
    apps = []
    for name, key in keys.items():
        stored = name == "stored"
        up = (
            {"key_mode": "stored", "key_enc": master.encrypt(UPSTREAM_KEY.encode()).decode()}
            if stored
            else {}
        )
        apps.append(
            {
                "id": name,
                "tenant": "acme",
                "key_sha256": hash_key(key),
                "upstreams": {
                    "openai": {"base_url": f"{base}/v1", **up},
                    "anthropic": {"base_url": base, **up},
                },
                "policy": policies.get(name, {"packs": ["dpdp", "secrets"]}),
                **({"rate_limit_rpm": 3} if name == "limited" else {}),
            }
        )
    return GatewayConfig.model_validate({"apps": apps})


@pytest.fixture
def harness_factory(mock_server: tuple[FastAPI, str]) -> Callable[..., Any]:
    mock, base = mock_server

    async def make(
        policies: dict[str, dict[str, Any]] | None = None,
        catalog: Catalog | None = None,
        **settings_kw: Any,
    ) -> AsyncIterator[Harness]:
        mk = Fernet.generate_key()
        master = Fernet(mk)
        names = ["default", "stored", "limited", *(policies or {}).keys()]
        keys = {n: new_gateway_key() for n in dict.fromkeys(names)}
        settings = make_settings(master_key=SecretStr(mk.decode()), **settings_kw)
        reg = Registry(
            build_config(keys, master, policies or {}, base),
            catalog or CATALOG,
            settings.master_key,
        )
        mock.state.received = []
        sink = MemorySink()
        gw = create_app(settings, reg, audit_sink=sink)
        h = Harness(gw, mock, sink, keys)
        async with (
            gw.router.lifespan_context(gw),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=gw), base_url="http://gw") as c,
        ):
            h.client = c
            yield h

    return make


@pytest.fixture
async def h(harness_factory: Callable[..., Any]) -> AsyncIterator[Harness]:
    async for x in harness_factory():
        yield x
