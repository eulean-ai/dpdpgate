"""Real sockets, real official SDKs: the way a customer app uses the gateway.

mock upstream <- gateway (uvicorn, YAML config, Fernet-stored key) <- openai/anthropic SDK
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anthropic
import openai
import pytest
import yaml
from cryptography.fernet import Fernet
from pydantic import SecretStr

from dpdpgate.app import create_app
from dpdpgate.audit import MemorySink
from dpdpgate.config import Settings, hash_key, new_gateway_key
from dpdpgate.fakes import Fakes
from tests.conftest import ServerThread, free_port
from tools.mock_upstream import create_mock


@pytest.fixture(scope="module")
def stack(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    mock = create_mock(chunk=3)
    mport, gport, dead_port = free_port(), free_port(), free_port()
    mk = Fernet.generate_key()
    keys = {"stored": new_gateway_key(), "dead": new_gateway_key()}
    enc = Fernet(mk).encrypt(b"sk-test-upstream-0000").decode()
    cfg = {
        "apps": [
            {
                "id": "e2e",
                "tenant": "acme",
                "key_sha256": hash_key(keys["stored"]),
                "upstreams": {
                    "openai": {
                        "base_url": f"http://127.0.0.1:{mport}/v1",
                        "key_mode": "stored",
                        "key_enc": enc,
                    },
                    "anthropic": {
                        "base_url": f"http://127.0.0.1:{mport}",
                        "key_mode": "stored",
                        "key_enc": enc,
                    },
                },
                "policy": {"packs": ["dpdp", "secrets"]},
            },
            {
                "id": "dead",
                "tenant": "acme",
                "key_sha256": hash_key(keys["dead"]),
                "upstreams": {"openai": {"base_url": f"http://127.0.0.1:{dead_port}/v1"}},
                "policy": {"packs": ["dpdp"]},
            },
        ]
    }
    path: Path = tmp_path_factory.mktemp("cfg") / "gateway.yaml"
    path.write_text(yaml.safe_dump(cfg))
    settings = Settings(  # type: ignore[call-arg]
        config_path=path, master_key=SecretStr(mk.decode()), audit_hmac_key=SecretStr("k" * 40)
    )
    sink = MemorySink()
    gw = create_app(settings, audit_sink=sink)
    with ServerThread(mock, mport), ServerThread(gw, gport):
        yield {"port": gport, "keys": keys, "mock": mock, "sink": sink}


@pytest.fixture
def oai(stack: dict[str, Any]) -> openai.OpenAI:
    return openai.OpenAI(
        base_url=f"http://127.0.0.1:{stack['port']}/v1",
        api_key=stack["keys"]["stored"],
        max_retries=0,
    )


@pytest.fixture
def ant(stack: dict[str, Any]) -> anthropic.Anthropic:
    return anthropic.Anthropic(
        base_url=f"http://127.0.0.1:{stack['port']}", api_key=stack["keys"]["stored"], max_retries=0
    )


def _prompt(f: Fakes) -> tuple[str, list[str]]:
    a, p, m = f.aadhaar(), f.pan(), f.mobile()
    return f"KYC for aadhaar {a}, PAN {p}, call {m}. Confirm aadhaar {a}.", [a, p, m]


def _upstream_saw(stack: dict[str, Any]) -> str:
    from dpdpgate import jsonio

    return jsonio.dumps(stack["mock"].state.received[-1]["body"]).decode()


def test_openai_sdk_non_stream(oai: openai.OpenAI, stack: dict[str, Any]) -> None:
    text, vals = _prompt(Fakes(1))
    r = oai.chat.completions.create(model="mock", messages=[{"role": "user", "content": text}])
    assert r.choices[0].message.content == "You said: " + text
    assert not any(v in _upstream_saw(stack) for v in vals)


def test_openai_sdk_stream(oai: openai.OpenAI, stack: dict[str, Any]) -> None:
    text, vals = _prompt(Fakes(2))
    out = "".join(
        c.choices[0].delta.content or ""
        for c in oai.chat.completions.create(
            model="mock", messages=[{"role": "user", "content": text}], stream=True
        )
        if c.choices
    )
    assert out == "You said: " + text
    assert not any(v in _upstream_saw(stack) for v in vals)


def test_anthropic_sdk_stream(ant: anthropic.Anthropic, stack: dict[str, Any]) -> None:
    text, vals = _prompt(Fakes(3))
    with ant.messages.stream(
        model="mock", max_tokens=50, messages=[{"role": "user", "content": text}]
    ) as s:
        out = "".join(s.text_stream)
    assert out == "You said: " + text
    assert not any(v in _upstream_saw(stack) for v in vals)


def test_anthropic_sdk_non_stream(ant: anthropic.Anthropic) -> None:
    text, _ = _prompt(Fakes(4))
    r = ant.messages.create(
        model="mock", max_tokens=50, messages=[{"role": "user", "content": text}]
    )
    assert r.content[0].text == "You said: " + text  # type: ignore[union-attr]


def test_sdk_sees_clear_block_error(oai: openai.OpenAI) -> None:
    with pytest.raises(openai.PermissionDeniedError) as ei:
        oai.chat.completions.create(
            model="mock", messages=[{"role": "user", "content": "key AKIAABCDEFGHIJKLMNOP"}]
        )
    assert "secrets.api_key" in str(ei.value)


def test_upstream_unreachable_is_502(stack: dict[str, Any]) -> None:
    c = openai.OpenAI(
        base_url=f"http://127.0.0.1:{stack['port']}/v1",
        api_key="sk-x",
        max_retries=0,
        default_headers={"x-dpdpgate-key": stack["keys"]["dead"]},
    )
    with pytest.raises(openai.APIStatusError) as ei:
        c.chat.completions.create(model="mock", messages=[{"role": "user", "content": "hi"}])
    assert ei.value.status_code == 502
