"""POST /v1/dpdpgate/inspect (file mode) and tenant admission errors shared with Postgres mode."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr

from dpdpgate.app import create_app
from dpdpgate.audit import MemorySink
from dpdpgate.config import Admission, AppRuntime, Registry, new_gateway_key
from dpdpgate.fakes import Fakes
from tests.conftest import CATALOG, Harness, build_config, make_settings

INSPECT = "/v1/dpdpgate/inspect"


@pytest.fixture
async def hp(harness_factory: Callable[..., Any]) -> AsyncIterator[Harness]:
    policies = {
        "blocker": {"packs": ["dpdp", "secrets"], "overrides": {"dpdp.pan": {"action": "block"}}},
        "redactor": {"packs": ["dpdp"], "overrides": {"dpdp.aadhaar": {"action": "redact"}}},
    }
    async for x in harness_factory(policies):
        yield x


async def test_inspect_tokenises_like_the_proxy(hp: Harness, fakes: Fakes) -> None:
    pan, aadhaar = fakes.pan(), fakes.aadhaar()
    text = f"My PAN is {pan} and again {pan}, aadhaar {aadhaar}."
    r = await hp.client.post(
        INSPECT, json={"text": text}, headers={"x-dpdpgate-key": hp.keys["default"]}
    )
    assert r.status_code == 200
    out = r.json()
    assert set(out) == {"request_id", "decision", "redacted", "findings"}
    assert out["decision"] == "tokenise"
    assert out["redacted"] == "My PAN is [PAN_1] and again [PAN_1], aadhaar [AADHAAR_1]."
    assert r.headers["x-dpdpgate-request-id"] == out["request_id"]
    assert r.headers["x-dpdpgate-decision"] == "tokenise"
    first = out["findings"][0]
    assert set(first) == {"rule_id", "category", "action", "confidence", "masked", "start", "end"}
    assert first["rule_id"] == "dpdp.pan" and first["action"] == "tokenise"
    assert text[first["start"] : first["end"]] == pan
    assert first["masked"] == "X" * 6 + pan[-4:]
    assert [f["start"] for f in out["findings"]] == sorted(f["start"] for f in out["findings"])
    # never the raw values, in the body or the audit
    assert pan not in r.text and aadhaar not in r.text
    ev = hp.sink.events[-1]
    assert ev.protocol == "inspect" and ev.model is None and not ev.stream
    assert ev.decision == "tokenise" and len(ev.findings) == 3 and ev.upstream_status is None
    assert pan not in ev.model_dump_json()
    assert hp.received == []  # no upstream call


async def test_inspect_matches_what_the_proxy_sends(hp: Harness, fakes: Fakes) -> None:
    text = f"Card {fakes.card()} for {fakes.email()}, call {fakes.mobile()}"
    key = {"x-dpdpgate-key": hp.keys["default"]}
    r = await hp.client.post(INSPECT, json={"text": text}, headers=key)
    body = {"model": "m", "messages": [{"role": "user", "content": text}]}
    await hp.client.post("/v1/chat/completions", json=body, headers=hp.headers())
    assert hp.received[-1]["body"]["messages"][0]["content"] == r.json()["redacted"]


async def test_inspect_block_is_a_dry_run_200(hp: Harness, fakes: Fakes) -> None:
    pan, aadhaar = fakes.pan(), fakes.aadhaar()
    r = await hp.client.post(
        INSPECT,
        json={"text": f"PAN {pan} aadhaar {aadhaar}"},
        headers={"x-dpdpgate-key": hp.keys["blocker"]},
    )
    assert r.status_code == 200
    out = r.json()
    assert out["decision"] == "block"
    assert {f["action"] for f in out["findings"]} == {"block", "tokenise"}
    assert hp.sink.events[-1].decision == "block"


async def test_inspect_redact_and_clean(hp: Harness, fakes: Fakes) -> None:
    key = {"x-dpdpgate-key": hp.keys["redactor"]}
    r = await hp.client.post(INSPECT, json={"text": f"aadhaar {fakes.aadhaar()}"}, headers=key)
    assert r.json()["redacted"] == "aadhaar [REDACTED:AADHAAR]"
    assert r.json()["decision"] == "redact"
    r = await hp.client.post(INSPECT, json={"text": "nothing personal"}, headers=key)
    assert r.json() == {
        "request_id": r.json()["request_id"],
        "decision": "allow",
        "redacted": "nothing personal",
        "findings": [],
    }


async def test_inspect_bearer_key_and_errors(hp: Harness) -> None:
    bearer = {"authorization": f"Bearer {hp.keys['default']}"}
    assert (await hp.client.post(INSPECT, json={"text": "hi"}, headers=bearer)).status_code == 200
    r = await hp.client.post(INSPECT, json={"text": "hi"})
    assert r.status_code == 401 and r.json()["error"]["type"] == "authentication_error"
    n = len(hp.sink.events)
    for bad in (b"not json", b'{"text": 5}', b"[1]", b'{"txt": "a"}'):
        r = await hp.client.post(INSPECT, content=bad, headers=bearer)
        assert r.status_code == 400 and r.json()["error"]["type"] == "invalid_request_error"
    assert len(hp.sink.events) == n + 4  # authenticated failures are audited


async def test_inspect_body_limit(harness_factory: Callable[..., Any]) -> None:
    async for h in harness_factory(max_body_bytes=100):
        r = await h.client.post(
            INSPECT, json={"text": "x" * 200}, headers={"x-dpdpgate-key": h.keys["default"]}
        )
        assert r.status_code == 413


# ---------------------------------------------------------------- tenant admission (any registry)


class _Gate(Registry):
    """File registry with a switchable tenant state, as PgRegistry reports it."""

    state = Admission.OK

    def admit(self, rt: AppRuntime) -> Admission:
        return self.state


@pytest.fixture
async def gated(
    mock_server: tuple[Any, str],
) -> AsyncIterator[tuple[httpx.AsyncClient, _Gate, MemorySink, str]]:

    _, base = mock_server
    key = new_gateway_key()
    reg = _Gate(
        build_config({"default": key}, Fernet(Fernet.generate_key()), {}, base), CATALOG, None
    )
    sink = MemorySink()
    gw = create_app(
        make_settings(master_key=SecretStr(Fernet.generate_key().decode())), reg, audit_sink=sink
    )
    async with (
        gw.router.lifespan_context(gw),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=gw), base_url="http://gw") as c,
    ):
        yield c, reg, sink, key


@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages", INSPECT])
async def test_disabled_tenant_and_quota(
    gated: tuple[httpx.AsyncClient, _Gate, MemorySink, str], path: str
) -> None:
    c, reg, sink, key = gated
    hdr = {"x-dpdpgate-key": key, "authorization": "Bearer sk-x"}
    msgs = [{"role": "user", "content": "hi"}]
    body = {"model": "m", "max_tokens": 5, "text": "hi", "messages": msgs}
    reg.state = Admission.TENANT_DISABLED
    r = await c.post(path, json=body, headers=hdr)
    assert r.status_code == 403
    err = r.json()["error"]
    assert err["type"] == "permission_error" and err["message"] == "This organisation is disabled."
    assert "x-dpdpgate-quota" not in r.headers

    reg.state = Admission.QUOTA_EXCEEDED
    r = await c.post(path, json=body, headers=hdr)
    assert r.status_code == 429 and r.headers["x-dpdpgate-quota"] == "exceeded"
    err = r.json()["error"]
    assert err["type"] == "rate_limit_error"
    assert err["message"] == "Monthly request limit reached for this plan. Upgrade or contact us."
    assert sink.events == []  # neither audited nor counted

    reg.state = Admission.OK
    assert (await c.post(path, json=body, headers=hdr)).status_code == 200
    assert len(sink.events) == 1


async def test_models_listing_checks_disabled_tenant_not_quota(
    gated: tuple[httpx.AsyncClient, _Gate, MemorySink, str],
) -> None:
    c, reg, _, key = gated
    hdr = {"x-dpdpgate-key": key, "authorization": "Bearer sk-x"}
    reg.state = Admission.TENANT_DISABLED
    assert (await c.get("/v1/models", headers=hdr)).status_code == 403
    reg.state = Admission.QUOTA_EXCEEDED
    assert (await c.get("/v1/models", headers=hdr)).status_code not in (403, 429)
