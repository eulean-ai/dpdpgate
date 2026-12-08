"""Quickstart mode: no config file, still authenticated, refuses ambiguous setups."""

from __future__ import annotations

import logging
import re

import pytest
from pydantic import SecretStr, ValidationError

from dpdpgate.config import Registry, Settings

KEY = "dpg_" + "q" * 40


def qs(**kw: object) -> Settings:
    return Settings(quickstart=True, _env_file=None, **kw)  # type: ignore[call-arg]


def test_quickstart_with_pinned_key() -> None:
    reg = Registry.from_settings(qs(quickstart_key=SecretStr(KEY)))
    rt = reg.lookup(KEY)
    assert rt is not None and reg.lookup("dpg_wrong") is None
    assert {"dpdp", "secrets"} <= set(rt.cfg.policy.packs)
    assert all(u.key_mode == "passthrough" for u in rt.cfg.upstreams.values())
    assert rt.cfg.upstreams["openai"].base_url == "https://api.openai.com/v1"


def test_generated_key_is_logged_and_works(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="dpdpgate"):
        reg = Registry.from_settings(qs())
    m = re.search(r"gateway key: (dpg_\S+)", caplog.text)
    assert m and reg.lookup(m.group(1)) is not None


def test_pinned_key_is_not_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING, logger="dpdpgate"):
        Registry.from_settings(qs(quickstart_key=SecretStr(KEY)))
    assert KEY not in caplog.text


def test_settings_refuse_ambiguous_or_weak_setups() -> None:
    with pytest.raises(ValidationError, match="AUDIT_HMAC_KEY is required"):
        Settings(_env_file=None)  # type: ignore[call-arg]
    with pytest.raises(ValidationError, match="use one"):
        qs(config_yaml="apps: []")
    with pytest.raises(ValidationError, match="dpg_"):
        qs(quickstart_key=SecretStr("short"))


def test_readme_quickstart_snippets_work_with_real_sdks() -> None:
    """Exactly the README: app keeps its provider key, adds x-dpdpgate-key, changes base URL."""
    import anthropic
    import openai

    from dpdpgate.app import create_app
    from dpdpgate.audit import MemorySink
    from tests.conftest import ServerThread, free_port
    from tools.mock_upstream import create_mock

    mock, mport, gport = create_mock(), free_port(), free_port()
    s = qs(
        quickstart_key=SecretStr(KEY),
        quickstart_openai_base_url=f"http://127.0.0.1:{mport}/v1",
        quickstart_anthropic_base_url=f"http://127.0.0.1:{mport}",
    )
    text = "Refund for PAN RXYPY7973A to neha556@okaxis"
    with ServerThread(mock, mport), ServerThread(create_app(s, audit_sink=MemorySink()), gport):
        oai = openai.OpenAI(
            base_url=f"http://127.0.0.1:{gport}/v1",
            api_key="sk-app-own-openai-key",
            default_headers={"x-dpdpgate-key": KEY},
            max_retries=0,
        )
        r = oai.chat.completions.create(model="m", messages=[{"role": "user", "content": text}])
        assert r.choices[0].message.content == "You said: " + text
        sent = mock.state.received[-1]
        assert sent["headers"]["authorization"] == "Bearer sk-app-own-openai-key"
        assert "RXYPY7973A" not in str(sent["body"]) and KEY not in str(sent["headers"])

        ant = anthropic.Anthropic(
            base_url=f"http://127.0.0.1:{gport}",
            api_key="sk-ant-app-own-key",
            default_headers={"x-dpdpgate-key": KEY},
            max_retries=0,
        )
        m = ant.messages.create(
            model="m", max_tokens=50, messages=[{"role": "user", "content": text}]
        )
        assert m.content[0].text == "You said: " + text  # type: ignore[union-attr]
        sent = mock.state.received[-1]
        hdr = sent["headers"]  # SDK versions differ: x-api-key or Authorization: Bearer
        assert "sk-ant-app-own-key" in (hdr.get("x-api-key", ""), hdr.get("authorization", "")[7:])
        assert "neha556@okaxis" not in str(sent["body"]) and KEY not in str(sent["headers"])
