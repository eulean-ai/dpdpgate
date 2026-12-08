"""Registry config: inline YAML (PaaS) and provider keys from env vars."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
import yaml
from fastapi import FastAPI
from pydantic import SecretStr, ValidationError

from dpdpgate.app import create_app
from dpdpgate.audit import MemorySink
from dpdpgate.config import (
    GatewayConfig,
    Registry,
    Settings,
    UpstreamConfig,
    hash_key,
    new_gateway_key,
)
from tests.conftest import CATALOG

ENV_KEY = "sk-test-from-env-0000"


def cfg(base: str, key: str) -> dict[str, Any]:
    return {
        "apps": [
            {
                "id": "demo",
                "tenant": "demo",
                "key_sha256": hash_key(key),
                "upstreams": {
                    "anthropic": {
                        "base_url": base,
                        "key_mode": "env",
                        "key_env": "TEST_PROVIDER_KEY",
                    }
                },
                "policy": {"packs": ["dpdp", "secrets"]},
            }
        ]
    }


def test_env_mode_requires_key_env_and_stored_requires_key_enc() -> None:
    with pytest.raises(ValidationError, match="key_env"):
        UpstreamConfig(base_url="https://x", key_mode="env")
    with pytest.raises(ValidationError, match="key_enc"):
        UpstreamConfig(base_url="https://x", key_mode="stored")
    with pytest.raises(ValidationError):
        UpstreamConfig(base_url="https://x", key_mode="env", key_env="lower-case")


def test_missing_env_key_fails_fast() -> None:
    gc = GatewayConfig.model_validate(cfg("https://x", new_gateway_key()))
    with pytest.raises(ValueError, match="TEST_PROVIDER_KEY is not set"):
        Registry(gc, CATALOG, None, env={})
    with pytest.raises(ValueError, match="is not set"):
        Registry(gc, CATALOG, None, env={"TEST_PROVIDER_KEY": "  "})


async def test_inline_yaml_and_env_key_end_to_end(
    mock_server: tuple[FastAPI, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    mock, base = mock_server
    mock.state.received = []
    gk = new_gateway_key()
    monkeypatch.setenv("TEST_PROVIDER_KEY", ENV_KEY)
    settings = Settings(  # type: ignore[call-arg]
        config_path="/nonexistent.yaml",
        config_yaml=yaml.safe_dump(cfg(base, gk)),
        audit_hmac_key=SecretStr("e" * 40),
    )
    gw = create_app(settings, audit_sink=MemorySink())
    async with (
        gw.router.lifespan_context(gw),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=gw), base_url="http://gw") as c,
    ):
        r = await c.post(
            "/v1/messages",
            json={
                "model": "mock",
                "max_tokens": 5,
                "messages": [{"role": "user", "content": "hi"}],
            },
            headers={"x-api-key": gk, "anthropic-version": "2023-06-01"},
        )
    assert r.status_code == 200
    sent = mock.state.received[-1]["headers"]
    assert sent["x-api-key"] == ENV_KEY
    assert sent["anthropic-version"] == "2023-06-01"
    assert gk not in str(sent)
